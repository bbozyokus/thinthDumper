import requests
import csv
import json
import os
import base64
import re
import argparse
import sys

# =========================
# Config
# =========================

def ensure_data_directory():
    """data dizinini oluşturur, yoksa oluşturur"""
    data_dir = "data"
    if not os.path.exists(data_dir):
        os.makedirs(data_dir)
        print(f"Directory '{data_dir}' created.")
    return data_dir

def ensure_asset_directory(asset_name):
    """data/{asset_name} dizinini oluşturur, yoksa oluşturur"""
    data_dir = ensure_data_directory()
    safe_asset_name = sanitize_filename(asset_name)
    asset_dir = os.path.join(data_dir, safe_asset_name)
    if not os.path.exists(asset_dir):
        os.makedirs(asset_dir)
        print(f"Directory '{asset_dir}' created.")
    return asset_dir

# This code contains listing and file download functions. Batch size can be adjusted through code.

API_ROOT = "https://platform.cyberthint.io/api/v1"
CONFIG_FILENAME = "config.json"
DLM_BASE = f"{API_ROOT}/data-leakage-monitoring"

def load_token_from_config():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(script_dir, CONFIG_FILENAME)
    if not os.path.exists(config_path):
        print(f"ERROR: '{CONFIG_FILENAME}' not found: {config_path}")
        exit()
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except json.JSONDecodeError as e:
        print(f"ERROR: '{CONFIG_FILENAME}' JSON format error: {e}")
        exit()

    # Priority: direct base64 'token'
    direct_token = cfg.get("token")
    if isinstance(direct_token, str) and direct_token.strip():
        return direct_token.strip()

    # Alternative: username + api_key -> generate base64 token
    username = cfg.get("username")
    api_key = cfg.get("api_key")
    if isinstance(username, str) and isinstance(api_key, str) and username and api_key:
        raw = f"{username}:{api_key}".encode("utf-8")
        return base64.b64encode(raw).decode("utf-8")

    print("ERROR: 'token' or 'username'+'api_key' not found in config.json.")
    exit()

token = load_token_from_config()
def colorize_status(status_text):
    value = str(status_text).strip().lower()
    RED = "\x1b[31m"
    YELLOW = "\x1b[33m"
    GREEN = "\x1b[32m"
    RESET = "\x1b[0m"
    if value == "pending":
        return f"{RED}{status_text}{RESET}"
    if value in ("scanning", "scan", "running"):
        return f"{YELLOW}{status_text}{RESET}"
    if value in ("done", "completed", "finished"):
        return f"{GREEN}{status_text}{RESET}"
    return str(status_text)

# Default values
DEFAULT_LIMIT = 100000
DEFAULT_OUTPUT = "csv"
DEFAULT_DUMP = "all"

# Endpoint list (used for menu and counting)
endpoints = [
    "leaked-data", "filtered-data", "url-data"
]

# Main menu removed - directly go to asset selection

# Count and false-positive filter removed

# =========================
# CSV Save Function
# =========================
def save_to_csv(data, filename, asset_name):
    if not data:
        # Not needed: single summary will be written at the end of process
        return
    asset_dir = ensure_asset_directory(asset_name)
    filepath = os.path.join(asset_dir, filename)
    keys = data[0].keys()
    with open(filepath, mode="w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(data)

# =========================
# JSON Save Function
# =========================
def save_to_json(data, filename, asset_name):
    if not data:
        return
    asset_dir = ensure_asset_directory(asset_name)
    filepath = os.path.join(asset_dir, filename)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

# =========================
# TXT Save Function
# =========================
def save_to_txt(data, filename, endpoint, asset_name):
    if not data:
        return 0, 0  # saved, skipped
    
    asset_dir = ensure_asset_directory(asset_name)
    filepath = os.path.join(asset_dir, filename)
    
    # If filtered-data or leaked-data, save in username:password format
    if endpoint in ["filtered-data", "leaked-data"]:
        saved_count = 0
        skipped_count = 0
        
        with open(filepath, "w", encoding="utf-8") as f:
            for record in data:
                username = record.get("username", "")
                password = record.get("password", "")
                
                # Check for empty values
                if username and password and username.strip() and password.strip():
                    f.write(f"{username}:{password}\n")
                    saved_count += 1
                else:
                    skipped_count += 1
        
        return saved_count, skipped_count
    else:
        # For other endpoints, save in normal JSON format
        with open(filepath, "w", encoding="utf-8") as f:
            for record in data:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return len(data), 0

# =========================
# Domain Save Function
# =========================
def save_to_domain(data, endpoint, asset_name):
    if not data:
        return 0, 0  # saved_users, saved_passwords
    
    # Only process filtered-data and leaked-data endpoints
    if endpoint not in ["filtered-data", "leaked-data"]:
        return 0, 0
    
    asset_dir = ensure_asset_directory(asset_name)
    safe_asset = sanitize_filename(asset_name)
    
    users_file = f"{safe_asset}_domain_users.txt"
    passwords_file = f"{safe_asset}_domain_passwords.txt"
    
    users_filepath = os.path.join(asset_dir, users_file)
    passwords_filepath = os.path.join(asset_dir, passwords_file)
    
    # Extract domain from asset name (e.g., "sendbird.com" from asset name)
    # Asset name might be like "sendbird.com" or contain domain info
    target_domain = asset_name.lower().strip()
    
    # If asset name doesn't contain a dot, it might not be a domain
    # In that case, we'll try to extract domain from the data itself
    if "." not in target_domain:
        # Try to find the most common domain in the data
        domain_counts = {}
        for record in data:
            username = record.get("username", "")
            if username and "@" in username:
                domain = username.split("@")[-1].lower().strip()
                domain_counts[domain] = domain_counts.get(domain, 0) + 1
        
        if domain_counts:
            # Use the most common domain
            target_domain = max(domain_counts, key=domain_counts.get)
    
    # Use sets to avoid duplicates
    unique_users = set()
    unique_passwords = set()
    
    for record in data:
        username = record.get("username", "")
        password = record.get("password", "")
        
        # Check for valid email format and non-empty password
        if username and password and username.strip() and password.strip():
            username = username.strip()
            password = password.strip()
            
            # Check if username contains @ (email format) and matches target domain
            if "@" in username:
                user_domain = username.split("@")[-1].lower().strip()
                if user_domain == target_domain:
                    unique_users.add(username)
                    unique_passwords.add(password)
    
    # Save unique users
    with open(users_filepath, "w", encoding="utf-8") as f:
        for user in sorted(unique_users):
            f.write(f"{user}\n")
    
    # Save unique passwords
    with open(passwords_filepath, "w", encoding="utf-8") as f:
        for password in sorted(unique_passwords):
            f.write(f"{password}\n")
    
    return len(unique_users), len(unique_passwords)

# =========================
# SQL Save Function
# =========================
def sanitize_identifier(name):
    name = name.strip().replace(" ", "_")
    return re.sub(r"[^A-Za-z0-9_]", "", name) or "table"

def escape_sql_value(value):
    if value is None:
        return "NULL"
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    s = str(value).replace("'", "''")
    return f"'{s}'"

def generate_sql_for_table(data, table_name):
    if not data:
        return ""
    sample = data[0]
    columns = list(sample.keys())
    table = sanitize_identifier(table_name)
    cols = ", ".join([f"`{sanitize_identifier(c)}`" for c in columns])
    parts = []
    cols_def = ", ".join([f"`{sanitize_identifier(c)}` TEXT" for c in columns])
    parts.append(f"-- Table: {table}\n")
    parts.append(f"CREATE TABLE IF NOT EXISTS `{table}` ({cols_def});\n")
    for rec in data:
        values = ", ".join([escape_sql_value(rec.get(k)) for k in columns])
        parts.append(f"INSERT INTO `{table}` ({cols}) VALUES ({values});\n")
    return "".join(parts)

def save_to_sql(data, filename, table_name, asset_name):
    if not data:
        return
    asset_dir = ensure_asset_directory(asset_name)
    filepath = os.path.join(asset_dir, filename)
    sql_text = generate_sql_for_table(data, table_name)
    with open(filepath, "a", encoding="utf-8") as f:
        f.write(sql_text)

# =========================
# DL Monitoring download flow (as function)
# =========================
def dl_monitoring_flow(limit=DEFAULT_LIMIT, output_format=DEFAULT_OUTPUT, dump_type=DEFAULT_DUMP, interactive=True):
    # 1. Fetch all scans
    all_scans = []
    offset = 0
    while True:
        params = {"offset": offset, "limit": limit, "status": "all"}
        r = requests.get(DLM_BASE, headers=headers, params=params)
        if r.status_code != 200:
            print(f"Error: {r.status_code} - {r.text}")
            break
        payload = r.json()
        batch = payload.get("data", [])
        if not batch:
            break
        all_scans.extend(batch)
        offset += limit

    if not all_scans:
        print("ERROR: No scans found.")
        return

    # 2. Asset selection - Always interactive
    def show_assets_page(scans, page=1, per_page=20):
        """Asset listesini sayfalama ile gösterir"""
        total_assets = len(scans)
        total_pages = (total_assets + per_page - 1) // per_page
        
        start_idx = (page - 1) * per_page
        end_idx = min(start_idx + per_page, total_assets)
        page_scans = scans[start_idx:end_idx]
        
        print(f"\nAssets (Page {page}/{total_pages}) - Total: {total_assets}")
        print("=" * 60)
        
        for idx, scan in enumerate(page_scans):
            global_idx = start_idx + idx + 1
            asset_name = scan.get("asset", "Unknown")
            status = scan.get("status", "Unknown")
            print(f"{global_idx:3d}. Asset: {asset_name} — Status: {colorize_status(status)}")
        
        return page_scans, start_idx
    
    # İlk sayfayı göster
    current_page = 1
    per_page = 20
    page_scans, start_idx = show_assets_page(all_scans, current_page, per_page)
    
    selected_assets = []
    
    while True:
        print(f"\nOptions:")
        print(f"• Enter asset number (1-{len(all_scans)}) to select")
        print(f"• Enter multiple numbers separated by commas (e.g., 1,5,10)")
        print(f"• 'n' for next page")
        print(f"• 'p' for previous page")
        print(f"• 'f' for first page")
        print(f"• 'l' for last page")
        print(f"• 'c' to confirm selection and proceed")
        print(f"• 'q' to quit")
        
        if selected_assets:
            print(f"\nSelected Assets ({len(selected_assets)}):")
            for i, asset in enumerate(selected_assets, 1):
                print(f"  {i}. {asset['name']}")
        
        choice = input(f"\nSelection: ").strip().lower()
        
        if choice == 'q':
            print("Operation cancelled.")
            return
        elif choice == 'c':
            if selected_assets:
                print(f"\nProceeding with {len(selected_assets)} selected assets...")
                break
            else:
                print("ERROR: No assets selected. Please select at least one asset.")
        elif choice == 'n':
            total_pages = (len(all_scans) + per_page - 1) // per_page
            if current_page < total_pages:
                current_page += 1
                page_scans, start_idx = show_assets_page(all_scans, current_page, per_page)
            else:
                print("Already on last page.")
        elif choice == 'p':
            if current_page > 1:
                current_page -= 1
                page_scans, start_idx = show_assets_page(all_scans, current_page, per_page)
            else:
                print("Already on first page.")
        elif choice == 'f':
            current_page = 1
            page_scans, start_idx = show_assets_page(all_scans, current_page, per_page)
        elif choice == 'l':
            total_pages = (len(all_scans) + per_page - 1) // per_page
            current_page = total_pages
            page_scans, start_idx = show_assets_page(all_scans, current_page, per_page)
        else:
            # Asset numarası seçimi (tek veya çoklu)
            try:
                if "," in choice:
                    # Çoklu seçim
                    choices = [c.strip() for c in choice.split(",")]
                    valid_choices = []
                    for c in choices:
                        try:
                            choice_num = int(c)
                            if 1 <= choice_num <= len(all_scans):
                                valid_choices.append(choice_num)
                            else:
                                print(f"Invalid selection: {c}. Please enter a number between 1 and {len(all_scans)}.")
                        except ValueError:
                            print(f"Invalid input: {c}. Please enter a valid number.")
                    
                    if valid_choices:
                        for choice_num in valid_choices:
                            scan = all_scans[choice_num - 1]
                            asset_name = scan.get("asset", "Unknown")
                            asset_id = scan["id"]
                            
                            # Duplicate kontrolü
                            if not any(asset['id'] == asset_id for asset in selected_assets):
                                selected_assets.append({
                                    'id': asset_id,
                                    'name': asset_name,
                                    'scan': scan
                                })
                                print(f"Added: {asset_name}")
                            else:
                                print(f"Already selected: {asset_name}")
                else:
                    # Tek seçim
                    choice_num = int(choice)
                    if 1 <= choice_num <= len(all_scans):
                        scan = all_scans[choice_num - 1]
                        asset_name = scan.get("asset", "Unknown")
                        asset_id = scan["id"]
                        
                        # Duplicate kontrolü
                        if not any(asset['id'] == asset_id for asset in selected_assets):
                            selected_assets.append({
                                'id': asset_id,
                                'name': asset_name,
                                'scan': scan
                            })
                            print(f"Added: {asset_name}")
                        else:
                            print(f"Already selected: {asset_name}")
                    else:
                        print(f"Invalid selection. Please enter a number between 1 and {len(all_scans)}.")
            except ValueError:
                print("Invalid input. Please enter a number or navigation command.")

    def sanitize_filename(name):
        name = name.strip().replace(" ", "_")
        name = re.sub(r"[^A-Za-z0-9._-]", "", name)
        return name or "asset"

    # 3. Endpoint selection
    if interactive:
        # Interactive mode: Endpoint menu
        print("\nSelect the data type you want to download:")
        print("0. All (all)")
        for i, ep in enumerate(endpoints, 1):
            print(f"{i}. {ep}")

        ep_choice = input(f"\nSelection (0-{len(endpoints)}): ")
        try:
            ep_idx = int(ep_choice)
            if not (0 <= ep_idx <= len(endpoints)):
                raise ValueError
        except ValueError:
            print("Invalid selection.")
            return

        if ep_idx == 0:
            selected_endpoints = endpoints
        else:
            selected_endpoints = [endpoints[ep_idx - 1]]
    else:
        # Batch mode: Based on command line parameter
        if dump_type == "all":
            selected_endpoints = endpoints
        else:
            if dump_type in endpoints:
                selected_endpoints = [dump_type]
            else:
                print(f"Invalid dump type: {dump_type}")
                return

    print(f"\nSelected endpoint(s): {selected_endpoints}")

    # 4. Output format
    if interactive:
        def ask_output_format():
            print("\nSelect output format(s):")
            print("1. CSV")
            print("2. JSON")
            print("3. SQL (INSERT file)")
            print("4. TXT")
            print("5. Domain (separate users and passwords)")
            print("6. All formats")
            print("\nYou can select multiple formats by separating with commas (e.g., 1,2,4)")
            choice = input("Selection (1-6 or comma-separated): ").strip()
            
            # Handle multiple selections
            if "," in choice:
                formats = []
                choices = [c.strip() for c in choice.split(",")]
                for c in choices:
                    if c == "1":
                        formats.append("csv")
                    elif c == "2":
                        formats.append("json")
                    elif c == "3":
                        formats.append("sql")
                    elif c == "4":
                        formats.append("txt")
                    elif c == "5":
                        formats.append("domain")
                return formats if formats else ["csv"]
            
            # Handle single selection
            if choice == "2":
                return ["json"]
            if choice == "3":
                return ["sql"]
            if choice == "4":
                return ["txt"]
            if choice == "5":
                return ["domain"]
            if choice == "6":
                return ["csv", "json", "sql", "txt", "domain"]
            return ["csv"]  # default
        output_format = ask_output_format()
    else:
        # Batch mode: Based on command line parameter
        # Convert single format to list for consistency
        if isinstance(output_format, str):
            output_format = [output_format]

    # 5. Fetch data for all selected assets
    sql_bundle = [] if "sql" in output_format else None
    
    for asset_idx, asset_info in enumerate(selected_assets, 1):
        selected_id = asset_info['id']
        selected_asset_name = asset_info['name']
        
        print(f"\n{'='*60}")
        print(f"Processing Asset {asset_idx}/{len(selected_assets)}: {selected_asset_name}")
        print(f"{'='*60}")
        
        for endpoint in selected_endpoints:
            print(f"\nFetching '{endpoint}' data from {selected_asset_name}...")
            all_data = []
            offset = 0
            total_fetched = 0

            try:
                while True:
                    params = {"offset": offset, "limit": limit}
                    url = f"{DLM_BASE}/{selected_id}/{endpoint}"
                    r = requests.get(url, headers=headers, params=params)
                    if r.status_code == 404:
                        print(f"ERROR: Endpoint not found or not supported: {endpoint}")
                        break
                    elif r.status_code != 200:
                        print(f"ERROR: {r.status_code} - {r.text}")
                        break
                    payload = r.json()
                    batch = payload.get("data", [])
                    if not batch:
                        break
                    all_data.extend(batch)
                    batch_count = len(batch)
                    total_fetched += batch_count
                    offset += limit
                    print(f"{batch_count} records fetched")
            except KeyboardInterrupt:
                print(f"\nWARNING: '{endpoint}' data fetching stopped with Ctrl+C. Saving data fetched so far...")

            safe_asset = sanitize_filename(selected_asset_name)
            
            # Save data in all selected formats
            for fmt in output_format:
                if fmt == "csv":
                    out_file = f"{safe_asset}_{endpoint}.csv"
                    save_to_csv(all_data, out_file, selected_asset_name)
                    saved_msg = f"{len(all_data)} records saved to '{out_file}' file."
                elif fmt == "json":
                    out_file = f"{safe_asset}_{endpoint}.json"
                    save_to_json(all_data, out_file, selected_asset_name)
                    saved_msg = f"{len(all_data)} records saved to '{out_file}' file."
                elif fmt == "txt":
                    out_file = f"{safe_asset}_{endpoint}.txt"
                    saved_count, skipped_count = save_to_txt(all_data, out_file, endpoint, selected_asset_name)
                    if endpoint in ["filtered-data", "leaked-data"]:
                        saved_msg = f"{saved_count} records saved to '{out_file}' file."
                        if skipped_count > 0:
                            saved_msg += f" WARNING: {skipped_count} records skipped (empty username/password)."
                    else:
                        saved_msg = f"{saved_count} records saved to '{out_file}' file."
                elif fmt == "sql":
                    table_name = f"{safe_asset}_{endpoint}"
                    sql_text = generate_sql_for_table(all_data, table_name)
                    if sql_text:
                        sql_bundle.append(sql_text)
                    saved_msg = f"{len(all_data)} records added to SQL output: table '{table_name}'"
                elif fmt == "domain":
                    saved_users, saved_passwords = save_to_domain(all_data, endpoint, selected_asset_name)
                    if endpoint in ["filtered-data", "leaked-data"]:
                        saved_msg = f"{saved_users} unique users and {saved_passwords} unique passwords saved to domain files."
                    else:
                        saved_msg = f"WARNING: Domain format only supports filtered-data and leaked-data endpoints."
                
                print(f"  {fmt.upper()}: {saved_msg}")
            
            print(f"\nTotal records fetched from {selected_asset_name}: {total_fetched}")
            if not all_data:
                print(f"WARNING: No data to save for {selected_asset_name}")

    if "sql" in output_format and sql_bundle:
        # Create a combined SQL file for all assets
        data_dir = ensure_data_directory()
        # Create filename with first asset name prefix
        first_asset_name = sanitize_filename(selected_assets[0]['name']) if selected_assets else "assets"
        out_file = f"{first_asset_name}_combined_assets.sql"
        filepath = os.path.join(data_dir, out_file)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write("-- Generated by thintdumper.py\n")
            f.write(f"-- Combined SQL for {len(selected_assets)} assets\n\n")
            for chunk in sql_bundle:
                f.write(chunk)
                f.write("\n")
        print(f"Combined SQL output file created: '{filepath}'")

def sanitize_filename(name):
    # convert spaces to underscores, keep alphanumeric and - _ . characters
    name = name.strip().replace(" ", "_")
    name = re.sub(r"[^A-Za-z0-9._-]", "", name)
    # if completely empty, give backup name
    return name or "asset"

# =========================
# Command line arguments
# =========================
def parse_arguments():
    parser = argparse.ArgumentParser(
        description="ThintDumper - CyberThint data download tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python thintdumper.py -i                    # Interactive mode
  python thintdumper.py -b 5000 -o json -d leaked    # Batch mode: 5000 records, JSON output, only leaked-data
  python thintdumper.py -b 1000 -o sql -d all        # Batch mode: 1000 records, SQL output, all data
  python thintdumper.py -b 5000 -o txt -d filtered   # Batch mode: 5000 records, TXT output (username:password format)
  python thintdumper.py -b 5000 -o domain -d leaked  # Batch mode: 5000 records, Domain output (separate users/passwords)
        """
    )
    
    parser.add_argument(
        "-i", "--interactive",
        action="store_true",
        help="Interactive menu mode (default)"
    )
    
    parser.add_argument(
        "-b", "--batch",
        type=int,
        default=DEFAULT_LIMIT,
        help=f"Limit for batch mode (default: {DEFAULT_LIMIT})"
    )
    
    parser.add_argument(
        "-o", "--output",
        choices=["txt", "json", "csv", "sql", "domain"],
        default=DEFAULT_OUTPUT,
        help=f"Output format (default: {DEFAULT_OUTPUT}). TXT format saves filtered-data and leaked-data in username:password format. Domain format saves unique users and passwords separately."
    )
    
    parser.add_argument(
        "-d", "--dump",
        choices=["leaked", "filtered", "url", "all"],
        default=DEFAULT_DUMP,
        help=f"Data type to download (default: {DEFAULT_DUMP})"
    )
    
    return parser.parse_args()

# =========================
# Main flow
# =========================
def main():
    # Define global variables
    global limit, headers
    
    # If no parameters given, switch to interactive mode
    if len(sys.argv) == 1:
        # Parameterless execution - interactive mode
        limit = DEFAULT_LIMIT
        headers = {
            "Authorization": f"Basic {token}",
            "Accept": "application/json"
        }
        
        # Directly start data download flow
        dl_monitoring_flow(limit=limit, output_format=DEFAULT_OUTPUT, dump_type=DEFAULT_DUMP, interactive=True)
        return
    
    # Parameterized execution
    args = parse_arguments()
    
    # Set global variables
    limit = args.batch
    headers = {
        "Authorization": f"Basic {token}",
        "Accept": "application/json"
    }
    
    # Mode determination
    if args.interactive:
        # Interactive mode - directly start data download flow
        dl_monitoring_flow(limit=limit, output_format=args.output, dump_type=args.dump, interactive=True)
    else:
        # Batch mode
        print("Starting batch mode...")
        print(f"Limit: {limit}")
        print(f"Output format: {args.output}")
        print(f"Data type: {args.dump}")
        print("Menu will be shown for asset selection...")
        
        dl_monitoring_flow(limit=limit, output_format=args.output, dump_type=args.dump, interactive=False)

if __name__ == "__main__":
    main()