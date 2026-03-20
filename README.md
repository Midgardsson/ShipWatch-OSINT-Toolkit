# ⚓ shipwatch — Maritime & Vehicle Intelligence

***MMSI vessel lookup, AIS position, Norwegian fishing vessel registry, licence plate lookup, and automatic owner OSINT pipeline***

Part of the [Midgardsson OSINT Kit](https://github.com/Midgardsson). Resolves a vessel or vehicle to its owner, then automatically runs a Brreg corporate lookup, Konkursregisteret check, OpenSanctions screen, and web dork against the owner's name.

---

## Repository structure

```
shipwatch/
├── shipwatch.py         # Main CLI tool
├── osint_config.json    # API keys (create from template below)
└── osint_cache.db       # SQLite cache (auto-created)
```

---

## shipwatch.py — CLI tool

### Requirements

```bash
pip install httpx rich pyvis networkx beautifulsoup4 ddgs
```

Python 3.10+ required.

### Usage

```bash
# MMSI direct lookup
python3 shipwatch.py --mmsi 257123456

# Vessel name search
python3 shipwatch.py --vessel "NORDKAPP"

# Norwegian licence plate
python3 shipwatch.py --plate AB12345

# Combine with output options
python3 shipwatch.py --mmsi 257123456 --json
python3 shipwatch.py --mmsi 257123456 --graph
```

### Data sources

#### Vessel / MMSI

| Source | Notes | Key needed |
|--------|-------|-----------|
| BarentsWatch Live AIS | Real-time position, name, call sign | Yes — `barentswatch_ais_client_id` + secret |
| BarentsWatch FiskInfo / Skipsregisteret | Owner, org.nr, registration mark | Yes — `barentswatch_client_id` + secret |
| Fiskeridirektoratet vessel-api | Fishing vessel registry, owner | No |
| VesselFinder | Public scrape fallback | No |
| MarineTraffic | Public scrape fallback (2nd attempt) | No |
| MyShipTracking | Vessel name search fallback | No |

BarentsWatch requires a free developer account at developer.barentswatch.no. Two separate OAuth2 scopes are used: `api` for FiskInfo/registry data and `ais` for live AIS position.

#### Licence plate

| Source | Notes | Key needed |
|--------|-------|-----------|
| Statens vegvesen API | Official REST API | Yes — `vegvesen_api_key` (BankID required) |
| car.info | Scrape fallback — works without API key | No |

The Vegvesen API key requires BankID verification — not accessible to non-Norwegians. `car.info` is used as a fallback and covers Norwegian plates via the Vegvesen database. Owner data is never returned (GDPR).

#### MMSI decode

The MID (first 3 digits of MMSI) is decoded against a built-in table covering all ITU MID assignments — flag state is resolved locally without any API call.

MMSI type detection: coast station (`00x`), group call (`0x`), SAR aircraft (`111x`), handheld VHF DSC (`8x`), standard vessel (9 digits).

### Owner pipeline

When an owner is resolved (from BarentsWatch, Fiskeridir, or Vegvesen), the tool automatically runs:

1. **Brreg direct lookup** by org.nr — company name, form, NACE code, address, employees, bankruptcy/dissolved status
2. **Brreg name search** — corporate roles linked to the owner (styreleder, daglig leder, etc.)
3. **Konkursregisteret** — bankruptcy quarantine check
4. **OpenSanctions** — sanctions screen (requires API key)
5. **Web dork** — DDG search for `"owner name"` and org.nr

The pipeline prints results inline and suggests the full `mosint.py --name` command for deeper person OSINT.

### Cache

Results cached in `osint_cache.db` (SQLite). AIS data: 1h TTL. Registry/plate data: 24h TTL.

### Configuration

Create `osint_config.json` in the same directory:

```json
{
  "barentswatch_client_id":         "",
  "barentswatch_client_secret":     "",
  "barentswatch_ais_client_id":     "",
  "barentswatch_ais_client_secret": "",
  "vegvesen_api_key":               "",
  "opensanctions_api_key":          ""
}
```

All keys are optional. Without BarentsWatch credentials, VesselFinder/MarineTraffic scrape is used. Without Vegvesen API key, car.info scrape is used.

---

## License

Code: MIT
Data sources: BarentsWatch (NLOD 2.0), Fiskeridirektoratet (NLOD 2.0), Vegvesen (NLOD 2.0), VesselFinder/MarineTraffic/car.info (public scrape)
