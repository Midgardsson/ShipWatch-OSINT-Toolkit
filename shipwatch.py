#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║  shipwatch — Midgardsson OSINT Kit                          ║
║  Maritime & Vehicle Intelligence                            ║
║  Input:  MMSI / vessel name / Norwegian licence plate       ║
║  Output: vessel data, AIS position, owner, Brreg pipeline  ║
╚══════════════════════════════════════════════════════════════╝

Data sources:
  - BarentsWatch Live AIS    (OAuth2, developer.barentswatch.no)
  - BarentsWatch FiskInfo    (vessel registry, owner data)
  - Fiskeridirektoratet API  (fishing vessel registry, free)
  - VesselFinder             (public scrape fallback)
  - MarineTraffic            (public scrape fallback)
  - Statens vegvesen         (vehicle lookup, NO plate)
  - car.info                 (scrape fallback for vegvesen)
  - Brreg                    (owner → corporate OSINT pipeline)
  - Konkursregisteret        (bankruptcy quarantine check)
  - OpenSanctions            (owner sanctions check)

Usage:
    python3 shipwatch.py --mmsi 257123456
    python3 shipwatch.py --vessel "NORDKAPP"
    python3 shipwatch.py --plate AB12345
    python3 shipwatch.py --mmsi 257123456 --json
"""

import asyncio
import argparse
import json
import sys
import time
import hashlib
import sqlite3
import pickle
from datetime import datetime
from dataclasses import dataclass, field

import httpx
import networkx as nx
from pyvis.network import Network
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

console = Console()
UA = "MidgardsonOSINT/2.0 (https://midgardsson.com) python-httpx"


# ═══════════════════════════════════════════════════════════════
# MODULE: CACHE
# ═══════════════════════════════════════════════════════════════

class OSINTCache:
    def __init__(self, db_path: str = "osint_cache.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as con:
            con.execute("""CREATE TABLE IF NOT EXISTS cache (
                key TEXT PRIMARY KEY, data BLOB NOT NULL,
                cached_at INTEGER NOT NULL, ttl INTEGER NOT NULL, hits INTEGER DEFAULT 0
            )""")
            con.commit()

    def _key(self, ns: str, q: str) -> str:
        return hashlib.sha256(f"{ns}:{q.lower().strip()}".encode()).hexdigest()

    def get(self, ns: str, q: str):
        try:
            with sqlite3.connect(self.db_path) as con:
                row = con.execute("SELECT data, cached_at, ttl FROM cache WHERE key=?",
                                  (self._key(ns, q),)).fetchone()
                if row and time.time() - row[1] < row[2]:
                    con.execute("UPDATE cache SET hits=hits+1 WHERE key=?", (self._key(ns, q),))
                    return pickle.loads(row[0])
                elif row:
                    con.execute("DELETE FROM cache WHERE key=?", (self._key(ns, q),))
        except Exception:
            pass
        return None

    def set(self, ns: str, q: str, value, ttl: int = 86400):
        try:
            with sqlite3.connect(self.db_path) as con:
                con.execute("INSERT OR REPLACE INTO cache (key,data,cached_at,ttl) VALUES (?,?,?,?)",
                            (self._key(ns, q), pickle.dumps(value), int(time.time()), ttl))
                con.commit()
        except Exception:
            pass

_cache = OSINTCache()


# ═══════════════════════════════════════════════════════════════
# MODULE: CONFIG
# ═══════════════════════════════════════════════════════════════

@dataclass
class ShipConfig:
    barentswatch_client_id:         str = ""
    barentswatch_client_secret:     str = ""
    barentswatch_ais_client_id:     str = ""
    barentswatch_ais_client_secret: str = ""
    vegvesen_api_key:               str = ""
    opensanctions_api_key:          str = ""

    @classmethod
    def from_file(cls, path: str = "osint_config.json"):
        import os
        cfg = cls()
        if os.path.exists(path):
            try:
                with open(path) as f:
                    data = json.load(f)
                cfg.barentswatch_client_id         = data.get("barentswatch_client_id", "")
                cfg.barentswatch_client_secret     = data.get("barentswatch_client_secret", "")
                cfg.barentswatch_ais_client_id     = data.get("barentswatch_ais_client_id", "")
                cfg.barentswatch_ais_client_secret = data.get("barentswatch_ais_client_secret", "")
                cfg.vegvesen_api_key               = data.get("vegvesen_api_key", "")
                cfg.opensanctions_api_key          = data.get("opensanctions_api_key", "")
                # backwards compat
                if not cfg.barentswatch_client_secret:
                    cfg.barentswatch_client_secret = data.get("barentswatch_token", "")
            except Exception:
                pass
        return cfg


# ═══════════════════════════════════════════════════════════════
# MODULE: GRAPH
# ═══════════════════════════════════════════════════════════════

class OSINTGraph:
    NODE_COLORS = {
        "person": "#ff6b9d", "domain": "#feca57", "finding": "#ff6b6b",
        "entity": "#10ac84", "social": "#0abde3",
    }

    def __init__(self):
        self.G = nx.DiGraph()

    def add_node(self, node_id: str, label: str, node_type: str):
        self.G.add_node(node_id, label=label, type=node_type,
                        color=self.NODE_COLORS.get(node_type, "#888"))

    def add_edge(self, src: str, dst: str, label: str = ""):
        if src in self.G and dst in self.G:
            self.G.add_edge(src, dst, label=label)

    def export_html(self, path: str):
        net = Network(height="800px", width="100%", bgcolor="#1a1a2e",
                      font_color="white", directed=True)
        net.from_nx(self.G)
        for node in net.nodes:
            node["title"] = f"{node.get('type','')}: {node.get('label','')}"
            node["size"]  = {"person": 35, "entity": 30, "finding": 20}.get(node.get("type",""), 15)
        net.set_options("""{"physics":{"forceAtlas2Based":{"gravitationalConstant":-50,
            "centralGravity":0.01,"springLength":100},"solver":"forceAtlas2Based",
            "stabilization":{"iterations":150}},"interaction":{"navigationButtons":true}}""")
        html = net.generate_html()
        header = f"""<div style="position:fixed;top:10px;left:10px;background:#1a1a2e;
            color:#ff6b9d;padding:8px 14px;border-radius:6px;font-family:monospace;
            font-size:13px;z-index:999;border:1px solid #ff6b9d">
            ⬡ shipwatch — Midgardsson OSINT &nbsp;|&nbsp;
            <span style="color:#aaa">{datetime.now().strftime('%Y-%m-%d %H:%M')}</span></div>"""
        html = html.replace("<body>", f"<body>{header}")
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)


# ═══════════════════════════════════════════════════════════════
# MODULE: MID TABLE — MMSI flag decode
# ═══════════════════════════════════════════════════════════════

MID_TABLE = {
    "201":"Albania","203":"Austria","210":"Cyprus","212":"Cyprus",
    "215":"Malta","218":"Germany","224":"Spain","226":"France",
    "229":"Malta","230":"Finland","232":"UK","233":"UK","235":"UK",
    "238":"Croatia","239":"Greece","240":"Greece","241":"Greece",
    "242":"Morocco","243":"Greece","244":"Netherlands","245":"Netherlands",
    "246":"Netherlands","247":"Italy","248":"Malta","249":"Malta",
    "250":"Ireland","251":"Iceland","252":"Liechtenstein","253":"Luxembourg",
    "254":"Monaco","255":"Portugal (Azores)","256":"Malta",
    "257":"Norway","258":"Norway","259":"Norway",
    "261":"Poland","262":"Montenegro","263":"Portugal",
    "264":"Romania","265":"Sweden","266":"Sweden","267":"Slovakia",
    "268":"San Marino","269":"Switzerland","270":"Czech Republic",
    "271":"Turkey","272":"Ukraine","273":"Russia","274":"North Macedonia",
    "275":"Latvia","276":"Estonia","277":"Lithuania","278":"Slovenia",
    "279":"Serbia","301":"Anguilla","303":"USA (Alaska)",
    "304":"Antigua and Barbuda","305":"Antigua and Barbuda",
    "306":"Netherlands Antilles","307":"Aruba","308":"Bahamas",
    "309":"Bahamas","310":"Bermuda","311":"Bahamas",
    "312":"Belize","314":"Barbados","316":"Canada",
    "319":"Cayman Islands","321":"Costa Rica","323":"Cuba",
    "325":"Dominica","327":"Dominican Republic","329":"Guadeloupe",
    "330":"Grenada","331":"Greenland","332":"Guatemala",
    "334":"Honduras","336":"Haiti","338":"USA","339":"USA",
    "341":"Jamaica","343":"Saint Kitts and Nevis","345":"Saint Lucia",
    "347":"Mexico","348":"Martinique","350":"Nicaragua",
    "351":"Panama","352":"Panama","353":"Panama","354":"Panama",
    "355":"Panama","356":"Panama","357":"Panama","358":"Panama",
    "359":"El Salvador","361":"Saint Pierre and Miquelon",
    "362":"Trinidad and Tobago","364":"Turks and Caicos",
    "366":"USA","367":"USA","368":"USA","369":"USA",
    "370":"Panama","371":"Panama","372":"Panama","373":"Panama",
    "374":"Panama","375":"Saint Vincent","376":"Saint Vincent",
    "377":"Saint Vincent","378":"British Virgin Islands",
    "379":"US Virgin Islands",
    "401":"Afghanistan","403":"Saudi Arabia","405":"Bangladesh",
    "408":"Bahrain","410":"Bhutan","412":"China","413":"China",
    "414":"China","416":"Taiwan","419":"India","422":"Iran",
    "423":"Azerbaijan","425":"Iraq","428":"Israel","431":"Japan",
    "432":"Japan","434":"Turkmenistan","436":"Kazakhstan",
    "437":"Uzbekistan","438":"Jordan","440":"South Korea",
    "441":"South Korea","443":"Palestine","445":"North Korea",
    "447":"Kuwait","450":"Lebanon","451":"Kyrgyzstan","453":"Macao",
    "455":"Maldives","457":"Mongolia","459":"Nepal","461":"Oman",
    "463":"Pakistan","466":"Qatar","468":"Syria","470":"UAE",
    "471":"UAE","472":"Tajikistan","473":"Yemen","477":"Hong Kong",
    "478":"Bosnia and Herzegovina",
    "501":"Antarctica","503":"Australia","506":"Myanmar",
    "508":"Brunei","510":"Micronesia","511":"Palau",
    "512":"New Zealand","514":"Cambodia","515":"Cambodia",
    "516":"Christmas Island","518":"Cook Islands","520":"Fiji",
    "523":"Cocos Islands","525":"Indonesia","529":"Kiribati",
    "531":"Laos","533":"Malaysia","536":"Northern Mariana Islands",
    "538":"Marshall Islands","540":"New Caledonia","542":"Niue",
    "544":"Nauru","546":"French Polynesia","548":"Philippines",
    "553":"Papua New Guinea","555":"Pitcairn Islands","557":"Solomon Islands",
    "559":"American Samoa","561":"Samoa","563":"Singapore",
    "564":"Singapore","565":"Singapore","566":"Singapore",
    "567":"Thailand","570":"Tonga","572":"Tuvalu",
    "574":"Vietnam","576":"Vanuatu","578":"Wallis and Futuna",
    "601":"South Africa","603":"Angola","605":"Algeria",
    "607":"Saint Paul and Amsterdam","608":"Ascension Island",
    "609":"Burundi","610":"Benin","611":"Botswana","612":"Central African Republic",
    "613":"Cameroon","615":"Congo","616":"Comoros","617":"Cabo Verde",
    "618":"Antarctica","619":"Ivory Coast","620":"Comoros","621":"Djibouti",
    "622":"Egypt","624":"Ethiopia","625":"Eritrea","626":"Gabon",
    "627":"Ghana","629":"Gambia","630":"Guinea-Bissau","631":"Equatorial Guinea",
    "632":"Guinea","633":"Burkina Faso","634":"Kenya","635":"Kerguelen Islands",
    "636":"Liberia","637":"Liberia","638":"South Sudan","642":"Libya",
    "644":"Lesotho","645":"Mauritius","647":"Madagascar","649":"Mali",
    "650":"Mozambique","654":"Mauritania","655":"Malawi","656":"Niger",
    "657":"Nigeria","659":"Namibia","660":"Reunion","661":"Rwanda",
    "662":"Sudan","663":"Senegal","664":"Seychelles","665":"Saint Helena",
    "666":"Somalia","667":"Sierra Leone","668":"Sao Tome and Principe",
    "669":"Swaziland","670":"Chad","671":"Togo","672":"Tunisia",
    "674":"Tanzania","675":"Uganda","676":"Democratic Republic of Congo",
    "677":"Tanzania","678":"Zambia","679":"Zimbabwe",
    "701":"Argentina","710":"Brazil","720":"Bolivia","725":"Chile",
    "730":"Colombia","735":"Ecuador","740":"Falkland Islands",
    "745":"Guiana","750":"Guyana","755":"Paraguay",
    "760":"Peru","765":"Suriname","770":"Uruguay","775":"Venezuela",
}

AIS_TYPES = {
    0:"Not available",20:"Wing in ground",21:"Wing in ground — hazardous A",
    22:"Wing in ground — hazardous B",23:"Wing in ground — hazardous C",
    24:"Wing in ground — hazardous D",25:"Wing in ground",26:"Wing in ground",
    27:"Wing in ground",28:"Wing in ground",29:"Wing in ground",
    30:"Fishing",31:"Towing",32:"Towing (large)",33:"Dredging/underwater ops",
    34:"Diving ops",35:"Military ops",36:"Sailing",37:"Pleasure craft",
    40:"High-speed craft",41:"High-speed craft — hazardous A",
    42:"High-speed craft — hazardous B",43:"High-speed craft — hazardous C",
    44:"High-speed craft — hazardous D",45:"High-speed craft",
    46:"High-speed craft",47:"High-speed craft",48:"High-speed craft",
    49:"High-speed craft",50:"Pilot vessel",51:"Search and rescue",
    52:"Tug",53:"Port tender",54:"Anti-pollution",55:"Law enforcement",
    56:"Spare",57:"Spare",58:"Medical transport",59:"Non-combatant ship",
    60:"Passenger",61:"Passenger — hazardous A",62:"Passenger — hazardous B",
    63:"Passenger — hazardous C",64:"Passenger — hazardous D",
    65:"Passenger",66:"Passenger",67:"Passenger",68:"Passenger",69:"Passenger",
    70:"Cargo",71:"Cargo — hazardous A",72:"Cargo — hazardous B",
    73:"Cargo — hazardous C",74:"Cargo — hazardous D",
    75:"Cargo",76:"Cargo",77:"Cargo",78:"Cargo",79:"Cargo",
    80:"Tanker",81:"Tanker — hazardous A",82:"Tanker — hazardous B",
    83:"Tanker — hazardous C",84:"Tanker — hazardous D",
    85:"Tanker",86:"Tanker",87:"Tanker",88:"Tanker",89:"Tanker",
    90:"Other",91:"Other — hazardous A",92:"Other — hazardous B",
    93:"Other — hazardous C",94:"Other — hazardous D",
    95:"Other",96:"Other",97:"Other",98:"Other",99:"Other",
}


# ═══════════════════════════════════════════════════════════════
# MODULE: BARENTSWATCH TOKEN
# ═══════════════════════════════════════════════════════════════

_bw_token_cache: dict = {}

async def get_barentswatch_token(client_id: str, client_secret: str, scope: str = "api") -> str:
    """BarentsWatch OAuth2 client_credentials token — cached per scope."""
    cache_key = f"{scope}:{client_id}"
    cached = _bw_token_cache.get(cache_key)
    if cached and cached["expires"] > time.time() + 60:
        return cached["token"]

    try:
        async with httpx.AsyncClient(timeout=15) as cl:
            r = await cl.post(
                "https://id.barentswatch.no/connect/token",
                data={
                    "client_id":     client_id,
                    "client_secret": client_secret,
                    "grant_type":    "client_credentials",
                    "scope":         scope,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if r.status_code == 200:
                data = r.json()
                token = data.get("access_token", "")
                expires_in = data.get("expires_in", 3600)
                _bw_token_cache[cache_key] = {
                    "token":   token,
                    "expires": time.time() + expires_in,
                }
                return token
            else:
                console.print(f"[dim yellow]BW token ({scope}): HTTP {r.status_code}[/]")
    except Exception as e:
        console.print(f"[dim yellow]BW token ({scope}): {e}[/]")

    return ""


# ═══════════════════════════════════════════════════════════════
# MODULE: BARENTSWATCH MMSI LOOKUP
# ═══════════════════════════════════════════════════════════════

async def barentswatch_mmsi_lookup(mmsi: str, cfg: ShipConfig) -> dict:
    """BarentsWatch FiskInfo + Skipsregisteret — owner and registry data."""
    result = {}

    # Try AIS scope first
    ais_id     = cfg.barentswatch_ais_client_id or cfg.barentswatch_client_id
    ais_secret = cfg.barentswatch_ais_client_secret or cfg.barentswatch_client_secret

    if ais_id and ais_secret:
        token = await get_barentswatch_token(ais_id, ais_secret, "ais")
        if token:
            try:
                async with httpx.AsyncClient(timeout=15,
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}) as cl:
                    r = await cl.get(
                        f"https://live.ais.barentswatch.no/v1/latest/combined",
                        params={"mmsi": mmsi},
                    )
                    if r.status_code == 200:
                        data = r.json()
                        if isinstance(data, list) and data:
                            v = data[0]
                        elif isinstance(data, dict):
                            v = data
                        else:
                            v = {}
                        if v:
                            ship_type_raw = v.get("shipType", v.get("ship_type", ""))
                            result.update({
                                "name":        v.get("name", v.get("shipName", "")),
                                "call_sign":   v.get("callSign", v.get("call_sign", "")),
                                "imo":         str(v.get("imo", "")),
                                "vessel_type": AIS_TYPES.get(int(ship_type_raw) if str(ship_type_raw).isdigit() else 0, f"Type {ship_type_raw}"),
                                "lat":         v.get("latitude", v.get("lat")),
                                "lon":         v.get("longitude", v.get("lon")),
                                "speed":       v.get("speedOverGround", v.get("speed")),
                                "destination": v.get("destination", ""),
                                "source_ais":  "BarentsWatch Live AIS",
                            })
            except Exception as e:
                console.print(f"[dim yellow]BW AIS lookup: {e}[/]")

    # FiskInfo / Skipsregisteret
    api_id     = cfg.barentswatch_client_id
    api_secret = cfg.barentswatch_client_secret
    if api_id and api_secret:
        token = await get_barentswatch_token(api_id, api_secret, "api")
        if token:
            try:
                async with httpx.AsyncClient(timeout=15,
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}) as cl:
                    for endpoint in [
                        f"https://www.barentswatch.no/bwapi/v2/fishingfacility/vessel/{mmsi}",
                        f"https://www.barentswatch.no/bwapi/v1/geodata/vessel/{mmsi}",
                    ]:
                        try:
                            r = await cl.get(endpoint)
                            if r.status_code == 200 and r.content:
                                d = r.json()
                                if isinstance(d, list) and d:
                                    d = d[0]
                                if d:
                                    result["flag"]        = d.get("countryOfRegistration", d.get("nationality",""))
                                    result["reg_nr"]      = d.get("registrationMark","")
                                    owner  = (d.get("shipowner") or d.get("owner") or
                                              d.get("ownerName") or d.get("registeredOwner") or "")
                                    org_nr = (d.get("shipownerOrganisationNumber") or
                                              d.get("orgNo") or d.get("ownerOrgNr") or "")
                                    if not owner and isinstance(d.get("shipowner"), dict):
                                        owner  = d["shipowner"].get("name","")
                                        org_nr = d["shipowner"].get("organisationNumber","")
                                    result["owner"]        = owner
                                    result["org_nr"]       = org_nr
                                    result["source_reg"]   = "BarentsWatch FiskInfo/Skipsregisteret"
                                    result["raw_fiskinfo"] = d
                                    break
                        except Exception:
                            pass
            except Exception as e:
                console.print(f"[dim yellow]BW FiskInfo: {e}[/]")

    return result


# ═══════════════════════════════════════════════════════════════
# MODULE: FISKERIDIREKTORATET
# ═══════════════════════════════════════════════════════════════

async def scan_fiskeridir_vessel(call_sign: str = "", name: str = "", mmsi: str = "") -> dict:
    """Fiskeridirektoratet vessel-api — public, no auth needed.
    Endpoint: https://api.fiskeridir.no/vessel-api/api/v1/vessels
    Best query: radioCallSign (exact match)."""
    params = {}
    if call_sign:
        params["radioCallSign"] = call_sign.upper()
    elif name:
        params["name"] = name.upper()
    else:
        return {}

    try:
        async with httpx.AsyncClient(timeout=12,
            headers={"Accept": "application/json", "User-Agent": UA}) as cl:
            r = await cl.get(
                "https://api.fiskeridir.no/vessel-api/api/v1/vessels",
                params=params,
            )
            if r.status_code != 200 or not r.content:
                return {}
            vessels = r.json()
            for v in vessels:
                cs  = v.get("radioCallSign","").upper()
                nm  = v.get("name","").upper()
                hit = (call_sign and cs == call_sign.upper()) or \
                      (name and nm == name.upper()) or \
                      (not call_sign and not name)
                if hit:
                    owners      = v.get("owners", [])
                    owner_entry = owners[0] if owners else {}
                    return {
                        "name":         v.get("name",""),
                        "reg_mark":     v.get("registrationMark",""),
                        "call_sign":    v.get("radioCallSign",""),
                        "imo":          v.get("imoNumber",""),
                        "length":       v.get("length",""),
                        "width":        v.get("width",""),
                        "tonnage":      v.get("tonnage",""),
                        "build_year":   v.get("buildYear",""),
                        "engine_power": v.get("enginePower",""),
                        "owner":        owner_entry.get("name",""),
                        "org_nr":       owner_entry.get("id","") if owner_entry.get("entityType") == "COMPANY" else "",
                        "owner_city":   owner_entry.get("city",""),
                        "owner_type":   owner_entry.get("entityType",""),
                        "all_owners":   owners,
                        "source_reg":   "Fiskeridirektoratet vessel-api",
                    }
    except Exception as e:
        console.print(f"[dim yellow]Fiskeridir vessel-api: {e}[/]")
    return {}


# ═══════════════════════════════════════════════════════════════
# MODULE: MMSI LOOKUP
# 1. MID → flag state decode
# 2. VesselFinder scrape
# 3. MarineTraffic scrape (fallback)
# 4. Manual links if all else fails
# ═══════════════════════════════════════════════════════════════

async def lookup_mmsi(mmsi: str) -> dict:
    """Direct MMSI lookup — vessel data from MMSI number."""
    mid          = mmsi[:3] if len(mmsi) >= 3 else "???"
    flag_country = MID_TABLE.get(mid, f"Unknown (MID: {mid})")

    mmsi_type = "Vessel (standard)"
    if mmsi.startswith("00"):
        mmsi_type = "Coast station / Coast Guard"
    elif mmsi.startswith("0") and not mmsi.startswith("00"):
        mmsi_type = "Group call"
    elif mmsi.startswith("111"):
        mmsi_type = "SAR aircraft"
    elif mmsi.startswith("8"):
        mmsi_type = "Handheld VHF DSC"
    elif len(mmsi) == 9 and mmsi[0] in "123456789":
        mmsi_type = "Maritime vessel"

    result = {
        "mmsi":        mmsi,
        "mid":         mid,
        "flag":        flag_country,
        "mmsi_type":   mmsi_type,
        "name":        None,
        "imo":         None,
        "call_sign":   None,
        "vessel_type": None,
        "gt":          None,
        "year_built":  None,
        "length":      None,
        "beam":        None,
        "status":      None,
        "speed":       None,
        "lat":         None,
        "lon":         None,
        "destination": None,
        "last_seen":   None,
        "source":      None,
        "urls": {
            "vesselfinder":   f"https://www.vesselfinder.com/vessels/details/{mmsi}",
            "marinetraffic":  f"https://www.marinetraffic.com/en/ais/details/ships/mmsi:{mmsi}",
            "myshiptracking": f"https://www.myshiptracking.com/vessels?mmsi={mmsi}",
            "fleetmon":       f"https://www.fleetmon.com/vessels/?search={mmsi}",
        }
    }

    try:
        async with httpx.AsyncClient(timeout=20, follow_redirects=True, headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "en-US,en;q=0.9",
        }) as cl:

            # 1. VesselFinder
            try:
                r = await cl.get(f"https://www.vesselfinder.com/vessels/details/{mmsi}")
                if r.status_code == 200 and "mmsi" in r.text.lower():
                    from bs4 import BeautifulSoup
                    soup = BeautifulSoup(r.text, "html.parser")

                    h1 = soup.find("h1")
                    if h1:
                        result["name"] = h1.get_text(strip=True).split("(")[0].strip()

                    for row in soup.select("table tr, .vessel-details tr, dl"):
                        cells = row.find_all(["td","dd","dt"])
                        if len(cells) >= 2:
                            label = cells[0].get_text(strip=True).lower()
                            value = cells[1].get_text(strip=True)
                            if "imo"        in label: result["imo"]         = value
                            elif "call"     in label: result["call_sign"]   = value
                            elif "type"     in label: result["vessel_type"] = value
                            elif "length"   in label: result["length"]      = value
                            elif "beam"     in label: result["beam"]        = value
                            elif "built"    in label: result["year_built"]  = value
                            elif "tonnage"  in label or "gross" in label: result["gt"] = value
                            elif "status"   in label: result["status"]      = value
                            elif "speed"    in label: result["speed"]       = value
                            elif "destinat" in label: result["destination"] = value

                    if result["name"]:
                        result["source"] = "VesselFinder"
            except Exception:
                pass

            # 2. MarineTraffic fallback
            if not result["name"]:
                try:
                    r = await cl.get(
                        f"https://www.marinetraffic.com/en/ais/details/ships/mmsi:{mmsi}",
                        headers={"Referer": "https://www.marinetraffic.com/"},
                    )
                    if r.status_code == 200:
                        from bs4 import BeautifulSoup
                        soup = BeautifulSoup(r.text, "html.parser")
                        h1 = soup.find("h1")
                        if h1:
                            result["name"]   = h1.get_text(strip=True).split("(")[0].strip()
                            result["source"] = "MarineTraffic"
                except Exception:
                    pass

    except Exception as e:
        console.print(f"[dim yellow]MMSI scrape: {e}[/]")

    return result


# ═══════════════════════════════════════════════════════════════
# MODULE: AIS VESSEL SEARCH BY NAME
# ═══════════════════════════════════════════════════════════════

async def scan_ais_ships(name: str, graph: OSINTGraph, bw_token: str = "") -> list:
    """AIS vessel position search by vessel name.

    Note: AIS vessel name ≠ person name. Relevant when the target
    owns a vessel (yacht, fishing boat) named after themselves.

    BarentsWatch Live AIS — requires OAuth2 (developer.barentswatch.no)
    Fallback: MyShipTracking public vessel search (scrape)"""
    cached = _cache.get("search", f"ais:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=15,
            headers={"Accept": "application/json", "User-Agent": UA}) as cl:

            if bw_token:
                r = await cl.get(
                    "https://live.ais.barentswatch.no/v1/latest/combined",
                    headers={"Authorization": f"Bearer {bw_token}"},
                    params={"Name": name.upper()},
                )
                if r.status_code == 200:
                    for vessel in r.json():
                        mmsi  = vessel.get("mmsi", "")
                        entry = {
                            "name":   vessel.get("name", ""),
                            "mmsi":   mmsi,
                            "imo":    vessel.get("imo", ""),
                            "type":   vessel.get("shipType", ""),
                            "flag":   vessel.get("country", ""),
                            "lat":    vessel.get("latitude", ""),
                            "lon":    vessel.get("longitude", ""),
                            "speed":  vessel.get("speedOverGround", ""),
                            "dest":   vessel.get("destination", ""),
                            "source": "BarentsWatch Live AIS",
                            "url":    f"https://www.barentswatch.no/seilas/fartoy/{mmsi}",
                        }
                        results.append(entry)
                        graph.add_node(f"ship:{mmsi}", f"⚓ {entry['name']} ({entry['flag']})", "domain")
                        graph.add_edge("target", f"ship:{mmsi}", f"vessel MMSI:{mmsi}")

            else:
                # MyShipTracking public search fallback
                try:
                    from bs4 import BeautifulSoup
                    r = await cl.get(
                        "https://www.myshiptracking.com/vessels",
                        params={"name": name, "type": "0"},
                        headers={**dict(cl.headers),
                                 "Accept": "text/html",
                                 "Referer": "https://www.myshiptracking.com/"},
                    )
                    if r.status_code == 200:
                        soup = BeautifulSoup(r.text, "html.parser")
                        for row in soup.select("table.vessels-list tr")[1:6]:
                            cols = row.select("td")
                            if len(cols) >= 4:
                                vname = cols[0].get_text(strip=True)
                                mmsi  = cols[1].get_text(strip=True)
                                flag  = cols[2].get_text(strip=True)
                                vtype = cols[3].get_text(strip=True)
                                if not vname:
                                    continue
                                entry = {
                                    "name":   vname,
                                    "mmsi":   mmsi,
                                    "flag":   flag,
                                    "type":   vtype,
                                    "source": "MyShipTracking",
                                    "url":    f"https://www.myshiptracking.com/vessels?name={vname}",
                                }
                                results.append(entry)
                                graph.add_node(f"ship:{mmsi}", f"⚓ {vname} ({flag})", "domain")
                                graph.add_edge("target", f"ship:{mmsi}", "vessel")
                except Exception:
                    pass

        _cache.set("search", f"ais:{name}", results, ttl=3600)
    except Exception as e:
        console.print(f"[dim yellow]AIS: {e}[/]")

    return results


# ═══════════════════════════════════════════════════════════════
# MODULE: VEGVESEN — Norwegian vehicle lookup
# ═══════════════════════════════════════════════════════════════

async def scan_vegvesen(plate: str, graph: OSINTGraph, api_key: str = "") -> dict:
    """Statens vegvesen — Norwegian licence plate vehicle lookup.
    With API key (osint_config.json → vegvesen_api_key): official REST API.
    Without: car.info scrape fallback (vegvesen.no is JS-rendered).
    Note: API key requires BankID — not accessible to non-Norwegians until ~2027.
    Returns: make, model, year, MOT status. Owner NOT returned (GDPR)."""
    cached = _cache.get("search", f"vegvesen:{plate}")
    if cached is not None:
        return cached

    result = {}
    plate_clean = plate.upper().replace(" ", "").replace("-", "")
    try:
        headers = {"Accept": "application/json", "User-Agent": UA}
        if api_key:
            headers["SVV-ApiKey"] = api_key

        async with httpx.AsyncClient(timeout=20, headers=headers, follow_redirects=True) as cl:
            if api_key:
                r = await cl.get(
                    "https://www.vegvesen.no/ws/no/vegvesen/kjoretoy/felles/datautlevering/enkeltoppslag/kjoretoydata",
                    params={"kjennemerke": plate_clean},
                )
                if r.status_code == 401:
                    console.print("[yellow]Vegvesen: API key invalid.[/]")
                    return {}
                if r.status_code == 404:
                    console.print(f"[dim]Vegvesen: {plate_clean} — not found.[/]")
                    return {}
                if r.status_code == 200:
                    data    = r.json()
                    kjoretoy = data.get("kjøretøy") or data
                    tek     = kjoretoy.get("tekniskeData", {})
                    godkj   = kjoretoy.get("godkjenning", {})
                    kjt_id  = kjoretoy.get("kjøretøyId", {})

                    def sla(lst, *keys):
                        if isinstance(lst, list) and lst:
                            obj = lst[0]
                            for k in keys:
                                obj = obj.get(k, "") if isinstance(obj, dict) else ""
                            return obj or ""
                        return ""

                    generelt   = tek.get("generelt", {})
                    motor_list = tek.get("motorOgDrivverk", {}).get("motor", [])
                    drivstoff  = ""
                    if motor_list:
                        ds = motor_list[0].get("drivstoff", [])
                        if ds:
                            drivstoff = ds[0].get("drivstoffKode", {}).get("kodeBeskrivelse", "")
                    pk = godkj.get("periodiskKjøretøykontroll", {})
                    result = {
                        "plate":      plate_clean,
                        "brand":      sla(generelt.get("merke", []), "merke"),
                        "model":      sla(generelt.get("handelsbetegnelse", []), "handelsbetegnelse"),
                        "year":       (generelt.get("årsmodell") or {}).get("årsmodell", ""),
                        "fuel":       drivstoff,
                        "color":      sla(kjoretoy.get("karosseriOgLasteplan", {}).get("rFarge", []), "kodeBeskrivelse"),
                        "vin":        kjt_id.get("understellsnummer", ""),
                        "eu_control": pk.get("sistGodkjent", ""),
                        "eu_expires": pk.get("kontrollfrist", ""),
                        "weight":     tek.get("vekter", {}).get("egenvekt", ""),
                        "seats":      tek.get("persontall", {}).get("sitteplasserTotalt", ""),
                        "source":     "Vegvesen API",
                        "url":        f"https://www.vegvesen.no/kjoretoy/kjop-og-salg/kjoretoyopplysninger/?registreringsnummer={plate_clean}",
                    }
            else:
                # car.info scrape fallback
                try:
                    from bs4 import BeautifulSoup
                except ImportError:
                    console.print("[yellow]Vegvesen scrape: pip install beautifulsoup4[/]")
                    return {}

                import re as _re
                car_info_url = f"https://www.car.info/en-no/license-plate/N/{plate_clean}"
                car_headers  = {
                    **headers,
                    "Referer":         "https://www.car.info/",
                    "Accept-Language": "en-US,en;q=0.9,no;q=0.8",
                    "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Cache-Control":   "no-cache",
                }
                r = await cl.get(car_info_url, headers=car_headers)

                if r.status_code == 429:
                    console.print(
                        f"[yellow]car.info: rate limit (429) — wait 60s or clear cache. "
                        f"Manual: {car_info_url}[/]"
                    )
                    return {"plate": plate_clean, "url": car_info_url}

                if r.status_code != 200:
                    console.print(f"[dim yellow]car.info HTTP {r.status_code} — {plate_clean}[/]")
                    return {"plate": plate_clean,
                            "url": f"https://www.vegvesen.no/kjoretoy/kjop-og-salg/kjoretoyopplysninger/?registreringsnummer={plate_clean}"}

                car_data = {}
                m = _re.search(r'\{"path":\{"brands":\{.+?"is_production":true', r.text, _re.DOTALL)
                if m:
                    raw_start = r.text.find(m.group(0)[:50])
                    depth, i, start = 0, raw_start, raw_start
                    for i in range(start, min(start + 50000, len(r.text))):
                        if r.text[i] == "{":   depth += 1
                        elif r.text[i] == "}":
                            depth -= 1
                            if depth == 0:
                                break
                    try:
                        car_data = json.loads(r.text[start:i+1])
                    except Exception:
                        pass

                attrs = {}
                if car_data:
                    for cat in car_data.get("attributes", {}).values():
                        for sub in cat.get("children", {}).values():
                            for sub2 in sub.get("children", {}).values():
                                for attr in sub2.get("children", {}).values():
                                    if isinstance(attr, dict) and "attr_name" in attr:
                                        attrs[attr["attr_name"]] = attr.get("attr_value", "")

                path   = car_data.get("path", {})
                brand  = path.get("brands",     {}).get("name", "")
                series = path.get("series",      {}).get("name", "")
                gen    = path.get("generations", {}).get("vehicle_info_gen", "") or path.get("generations", {}).get("name", "")
                year   = str(path.get("model_years", {}).get("year", ""))
                engine_full = path.get("model_gen_engines", {}).get("name", "")

                if not brand:
                    console.print(f"[yellow]car.info: no data found — {plate_clean}. Manual: {car_info_url}[/]")
                    return {"plate": plate_clean, "url": car_info_url}

                result = {
                    "plate":        plate_clean,
                    "brand":        brand,
                    "model":        series,
                    "generation":   gen,
                    "year":         year,
                    "engine":       engine_full,
                    "power_kw":     attrs.get("Power", ""),
                    "horsepower":   attrs.get("Horsepower", ""),
                    "displacement": attrs.get("Displacement", ""),
                    "cylinders":    attrs.get("Cylinders", ""),
                    "torque":       attrs.get("Torque", ""),
                    "turbo":        attrs.get("Turbocharger", ""),
                    "source":       "car.info (Statens vegvesen)",
                    "url":          car_info_url,
                }

            if result:
                nid   = f"plate:{plate_clean}"
                label = f"🚗 {plate_clean} {result.get('brand','')} {result.get('model','')}".strip()
                graph.add_node(nid, label, "domain")
                graph.add_edge("target", nid, "licence plate")

        _cache.set("search", f"vegvesen:{plate}", result, ttl=86400)
    except Exception as e:
        console.print(f"[dim yellow]Vegvesen: {e}[/]")

    return result


# ═══════════════════════════════════════════════════════════════
# MODULE: OWNER PIPELINE
# When owner is known: Brreg → Konkursregisteret → OpenSanctions → web dork
# ═══════════════════════════════════════════════════════════════

async def run_owner_pipeline(owner: str, org_nr: str, cfg: ShipConfig):
    """Automatic OSINT pipeline for a vessel/vehicle owner."""
    console.print(f"\n  [bold yellow]⚠ Owner:[/] [bold]{owner}[/]", end="")
    if org_nr:
        console.print(f"  [dim](org.nr: {org_nr})[/]", end="")
    console.print()

    graph = OSINTGraph()
    graph.add_node("target", owner, "person")

    # 1. Brreg direct lookup by org.nr
    if org_nr:
        try:
            async with httpx.AsyncClient(timeout=12,
                headers={"Accept": "application/json", "User-Agent": UA}) as cl:
                r = await cl.get(
                    f"https://data.brreg.no/enhetsregisteret/api/enheter/{org_nr}"
                )
                if r.status_code == 200:
                    e   = r.json()
                    console.print(f"\n  [cyan]◈ Brreg company record (org.nr {org_nr}):[/]")
                    cname  = e.get("navn", owner)
                    cform  = e.get("organisasjonsform", {}).get("beskrivelse", "")
                    cnace  = e.get("naeringskode1", {}).get("beskrivelse", "")
                    cadr   = e.get("forretningsadresse", {})
                    cadr_s = ", ".join(filter(None, [
                        " ".join(cadr.get("adresse", [])),
                        cadr.get("postnummer",""),
                        cadr.get("poststed",""),
                    ]))
                    ckonk  = e.get("konkurs", False)
                    cavslu = e.get("avviklet", False)
                    reg    = e.get("registreringsdatoEnhetsregisteret","")
                    emp    = e.get("antallAnsatte","")
                    for lbl, val in [
                        ("Name",       cname),
                        ("Form",       cform),
                        ("NACE",       cnace),
                        ("Address",    cadr_s),
                        ("Registered", reg),
                        ("Employees",  emp),
                        ("Bankrupt",   "⚠ YES" if ckonk  else None),
                        ("Dissolved",  "⚠ YES" if cavslu else None),
                    ]:
                        if val and str(val).strip() not in ("","None","0"):
                            console.print(f"    {(lbl+':'):<16} {val}")
                    console.print(f"    [dim]→ https://www.brreg.no/foretak/oppslag/?orgnr={org_nr}[/]")
        except Exception as e_:
            console.print(f"  [dim yellow]Brreg direct lookup: {e_}[/]")

    # 2. Brreg name search
    console.print(f"\n  [dim]Brreg name search: {owner}...[/]")
    try:
        async with httpx.AsyncClient(timeout=15,
            headers={"Accept": "application/json", "User-Agent": UA}) as cl:
            r = await cl.get(
                "https://data.brreg.no/enhetsregisteret/api/roller/person/search",
                params={"navn": owner.upper(), "size": 10},
            )
            if r.status_code == 200:
                data = r.json()
                hits = []
                for item in data.get("_embedded", {}).get("rollegrupper", [])[:10]:
                    enhet = item.get("enhet", {})
                    for rolle in item.get("roller", []):
                        active = not rolle.get("fratraadt", False)
                        hits.append({
                            "name":    f"{rolle.get('person',{}).get('navn',{}).get('fornavn','')} {rolle.get('person',{}).get('navn',{}).get('etternavn','')}".strip(),
                            "role":    rolle.get("type", {}).get("beskrivelse", ""),
                            "company": enhet.get("navn", ""),
                            "active":  active,
                        })
                if hits:
                    console.print(f"  [cyan]◈ Related persons / roles:[/]")
                    for b in hits[:6]:
                        status = "" if b.get("active") else " [dim][inactive][/]"
                        console.print(f"    {b.get('name','?'):<28} {b.get('role','?'):<22} @ {b.get('company','?')}{status}")
    except Exception as e_:
        console.print(f"  [dim yellow]Brreg name search: {e_}[/]")

    # 3. Konkursregisteret
    try:
        async with httpx.AsyncClient(timeout=15,
            headers={"Accept": "application/json", "User-Agent": UA}) as cl:
            r = await cl.get(
                "https://data.brreg.no/konkursregisteret/api/kunngjoeringer",
                params={"navn": owner.upper(), "size": 5, "type": "KONKURSKARANTENE"},
            )
            if r.status_code == 200:
                konkurs = r.json().get("_embedded", {}).get("kunngjoeringer", [])
                if konkurs:
                    console.print(f"\n  [bold red]⚠ Konkursregisteret: {len(konkurs)} hit(s)![/]")
                    for k in konkurs[:3]:
                        console.print(f"    {k.get('debitor',{}).get('navn','?')} ({k.get('karanteneStartDato','')})")
    except Exception:
        pass

    # 4. OpenSanctions quick check
    if cfg.opensanctions_api_key:
        console.print(f"  [dim]OpenSanctions: {owner}...[/]", end="")
        try:
            payload = {"queries": {"q": {"schema": "Person", "properties": {"name": [owner]}}}}
            async with httpx.AsyncClient(timeout=15) as cl:
                r = await cl.post(
                    "https://api.opensanctions.org/match/default",
                    json=payload,
                    headers={"Authorization": f"ApiKey {cfg.opensanctions_api_key}", "Content-Type": "application/json"},
                )
                if r.status_code == 200:
                    sanctions = [item for item in r.json().get("responses",{}).get("q",{}).get("results",[]) if item.get("score",0) >= 0.5]
                    if sanctions:
                        console.print(f" [bold red]HIT![/]")
                        for s in sanctions[:3]:
                            console.print(f"    ⚠ {s.get('caption','?')} — {', '.join(s.get('datasets',[])[:3])}")
                    else:
                        console.print(f" [green]clear[/]")
        except Exception as e_:
            console.print(f" [dim yellow]{e_}[/]")

    # 5. Web dork
    console.print(f"\n  [dim]Web dork: \"{owner}\"...[/]")
    try:
        try:
            from ddgs import DDGS
        except ImportError:
            from duckduckgo_search import DDGS
        dork_q = f'"{owner}"'
        if org_nr:
            dork_q += f' OR "{org_nr}"'
        with DDGS() as d:
            dork_results = list(d.text(dork_q, max_results=5))
        if dork_results:
            console.print(f"  [cyan]◈ Web results:[/]")
            for dr in dork_results[:5]:
                console.print(f"    [link={dr.get('href','')}]{dr.get('title','?')[:60]}[/link]")
                console.print(f"    [dim]{dr.get('href','')}[/]")
    except Exception:
        pass

    console.print(f"\n  [dim]→ Full person OSINT: python3 mosint.py --name '{owner}'[/]")


# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="shipwatch — Midgardsson Maritime & Vehicle OSINT")
    parser.add_argument("--mmsi",   help="MMSI number (e.g. 257123456)")
    parser.add_argument("--vessel", help="Vessel name search")
    parser.add_argument("--plate",  help="Norwegian licence plate (e.g. AB12345)")
    parser.add_argument("--output", default="shipwatch_report", help="Output filename prefix")
    parser.add_argument("--json",   action="store_true", help="JSON export")
    parser.add_argument("--graph",  action="store_true", help="Export relationship graph HTML")
    args = parser.parse_args()

    if not any([args.mmsi, args.vessel, args.plate]):
        parser.print_help()
        sys.exit(1)

    console.print(Panel(
        "[bold cyan]⬡ shipwatch — Midgardsson OSINT Kit[/]\n"
        "[dim]Maritime & Vehicle Intelligence[/]\n"
        "[dim]Midgardsson Intelligence — For authorised research only.[/]",
        border_style="cyan"
    ))

    cfg   = ShipConfig.from_file()
    graph = OSINTGraph()

    async def run():
        report = {}

        # ── MMSI lookup ────────────────────────────────────────────────
        if args.mmsi:
            mmsi = args.mmsi.strip()
            console.print(f"\n[cyan]⬡ MMSI lookup: {mmsi}[/]")

            bw_data   = {}
            if (cfg.barentswatch_ais_client_id and cfg.barentswatch_ais_client_secret) or \
               (cfg.barentswatch_client_id     and cfg.barentswatch_client_secret):
                console.print(f"  [dim]BarentsWatch API...[/]", end="")
                bw_data = await barentswatch_mmsi_lookup(mmsi, cfg)
                if bw_data:
                    console.print(f" [green]OK[/]")
                else:
                    console.print(f" [yellow]no data[/]")

            mmsi_data = await lookup_mmsi(mmsi)
            mmsi_data.update({k: v for k, v in bw_data.items() if v})

            mid       = mmsi_data.get("mid", mmsi[:3])
            flag      = mmsi_data.get("flag", "?")
            mmsi_type = mmsi_data.get("mmsi_type", "vessel")
            vname     = mmsi_data.get("name", "")
            owner     = mmsi_data.get("owner", "")
            org_nr    = mmsi_data.get("org_nr", "")

            console.print(f"  [dim]MID {mid} → {flag}  |  {mmsi_type}[/]")

            if vname:
                src = mmsi_data.get("source_ais") or mmsi_data.get("source_reg") or mmsi_data.get("source","")
                console.print(f"  [green bold]⚓ {vname}[/]  [dim]({src})[/]")

            rows = [
                ("IMO",          mmsi_data.get("imo")),
                ("Call sign",    mmsi_data.get("call_sign")),
                ("Vessel type",  mmsi_data.get("vessel_type")),
                ("Length",       (lambda l: (lambda p: f"{p[0].strip().rstrip('m').strip()} m  |  Beam: {p[1].strip().rstrip('m').strip()} m")(str(l).split('/'))
                                  if l and "/" in str(l) else (f"{str(l).rstrip('m').strip()} m" if l else None))(mmsi_data.get("length"))),
                ("Speed",        f"{mmsi_data['speed']} kn" if mmsi_data.get("speed") else None),
                ("Destination",  mmsi_data.get("destination")),
                ("Position",     f"lat:{mmsi_data['lat']:.4f} lon:{mmsi_data['lon']:.4f}"
                                  if mmsi_data.get("lat") and mmsi_data.get("lon") else None),
                ("Fiskemerke",   mmsi_data.get("reg_nr") or mmsi_data.get("reg_mark")),
                ("Flag",         mmsi_data.get("flag")),
                ("Built",        str(mmsi_data["build_year"]) if mmsi_data.get("build_year") else None),
                ("Engine power", f"{mmsi_data['engine_power']} kW" if mmsi_data.get("engine_power") else None),
            ]
            for label, val in rows:
                if val and str(val).strip() not in ("-", "None", ""):
                    console.print(f"    {(label+':'):<18} {val}")

            # Fiskeridirektoratet fallback for owner
            if not owner and (mmsi_data.get("call_sign") or vname):
                fd = await scan_fiskeridir_vessel(
                    call_sign=mmsi_data.get("call_sign",""),
                    name=vname,
                )
                if fd:
                    owner  = fd.get("owner","")
                    org_nr = fd.get("org_nr","")
                    if owner:
                        mmsi_data["owner"]      = owner
                        mmsi_data["org_nr"]     = org_nr
                        mmsi_data["source_reg"] = fd.get("source_reg","")

            if owner:
                graph.add_node("target", owner, "person")
                await run_owner_pipeline(owner, org_nr, cfg)

            console.print(f"\n  [dim]Search links:[/]")
            for site, url in mmsi_data.get("urls", {}).items():
                console.print(f"    {site}: {url}")

            report["mmsi"] = mmsi_data

        # ── Vessel name search ─────────────────────────────────────────
        if args.vessel:
            console.print(f"\n[cyan]⬡ Vessel name search: {args.vessel}[/]")
            bw_token = ""
            ais_id     = cfg.barentswatch_ais_client_id or cfg.barentswatch_client_id
            ais_secret = cfg.barentswatch_ais_client_secret or cfg.barentswatch_client_secret
            if ais_id and ais_secret:
                bw_token = await get_barentswatch_token(ais_id, ais_secret, "ais")
            graph.add_node("target", args.vessel, "domain")
            ships = await scan_ais_ships(args.vessel, graph, bw_token=bw_token)
            if ships:
                t = Table("Vessel", "MMSI", "Flag", "Speed", "Destination",
                          box=box.SIMPLE, border_style="cyan")
                for s in ships[:10]:
                    t.add_row(s.get("name",""), str(s.get("mmsi","")),
                              s.get("flag",""), str(s.get("speed","")),
                              s.get("dest","")[:20])
                console.print(t)

                # Also check Fiskeridir for first result
                if ships[0].get("mmsi"):
                    fd = await scan_fiskeridir_vessel(name=ships[0].get("name",""))
                    if fd and fd.get("owner"):
                        console.print(f"  [cyan]Fiskeridir owner:[/] {fd['owner']}")
            else:
                console.print(f"  [dim]No vessels found.[/]")
            report["vessels"] = ships

        # ── Licence plate ─────────────────────────────────────────────
        if args.plate:
            console.print(f"\n[cyan]⬡ Vegvesen plate lookup: {args.plate}[/]")
            graph.add_node("target", args.plate, "domain")
            plate_data = await scan_vegvesen(args.plate, graph, api_key=cfg.vegvesen_api_key)
            if plate_data and plate_data.get("brand"):
                gen = f" [{plate_data['generation']}]" if plate_data.get("generation") else ""
                console.print(f"  [green bold]✓ {plate_data['brand']} {plate_data['model']}{gen} ({plate_data['year']})[/]")
                for lbl, key in [
                    ("Engine",       "engine"),
                    ("Power",        "power_kw"),
                    ("Horsepower",   "horsepower"),
                    ("Displacement", "displacement"),
                    ("Cylinders",    "cylinders"),
                    ("Torque",       "torque"),
                    ("Fuel",         "fuel"),
                    ("Colour",       "color"),
                    ("MOT last",     "eu_control"),
                    ("MOT expires",  "eu_expires"),
                ]:
                    val = plate_data.get(key,"")
                    if val:
                        console.print(f"    {(lbl+':'):<16} {val}")
                console.print(f"    [dim]Source: {plate_data.get('source','car.info')} — {plate_data.get('url','')}[/]")
            elif plate_data and plate_data.get("url"):
                console.print(f"  [dim]Details: {plate_data['url']}[/]")
            else:
                console.print(f"  [dim]No results.[/]")
            report["plate"] = plate_data

        if args.graph:
            graph_path = f"{args.output}_graph.html"
            graph.export_html(graph_path)
            console.print(f"\n[dim]⬡ Graph saved: {graph_path}[/]")

        if args.json:
            from datetime import datetime as _dt
            json_path = f"{args.output}.json"
            full_report = {
                "_meta": {
                    "tool":      "shipwatch — Midgardsson OSINT Kit",
                    "generated": _dt.utcnow().isoformat() + "Z",
                    "query": {
                        "mmsi":   args.mmsi or "",
                        "vessel": args.vessel or "",
                        "plate":  args.plate or "",
                    },
                },
                **report,
            }
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(full_report, f, ensure_ascii=False, indent=2, default=str)
            console.print(f"[dim]⬡ JSON saved: {json_path}[/]")

    asyncio.run(run())
    console.print()
    console.rule("[dim]Midgardsson Intelligence — For authorised research only.[/]")


if __name__ == "__main__":
    main()
