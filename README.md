# ThintDumper

A data extraction tool for CyberThint's Data Leakage Monitoring platform.

## Features

- **Multiple Output Formats**: CSV, JSON, SQL, TXT, and Domain-specific extraction
- **Interactive & Batch Modes**: User-friendly interface or command-line automation
- **Asset Management**: Multi-asset selection with pagination
- **Domain Filtering**: Extract credentials specific to target domains
- **Data Deduplication**: Automatic removal of duplicate entries
- **Flexible Export**: Customizable data extraction with endpoint selection

## Installation

1. Clone the repository
2. Install dependencies: `pip install requests`
3. Create `config.json` with your credentials

## Configuration

Create a `config.json` file:

```json
{
  "username": "your_username",
  "api_key": "your_api_key"
}
```

## Usage

### Interactive Mode
```bash
python thintdumper.py
```

### Batch Mode
```bash
# JSON output for leaked data
python thintdumper.py -b 5000 -o json -d leaked

# Domain-specific extraction
python thintdumper.py -b 10000 -o domain -d filtered

# SQL export for all data types
python thintdumper.py -b 1000 -o sql -d all
```

## Output Formats

- **CSV**: Structured tabular data
- **JSON**: Raw API response format
- **TXT**: Username:password pairs
- **SQL**: Database INSERT statements
- **Domain**: Separate files for domain users and passwords

## Command Line Options

- `-i, --interactive`: Interactive mode (default)
- `-b, --batch`: Batch size limit
- `-o, --output`: Output format (csv, json, sql, txt, domain)
- `-d, --dump`: Data type (leaked, filtered, url, all)

## Output Structure

```
data/
├── asset_name/
│   ├── asset_name_leaked-data.csv
│   ├── asset_name_domain_users.txt
│   └── asset_name_domain_passwords.txt
└── combined_assets.sql
```