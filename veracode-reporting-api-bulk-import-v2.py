from veracode_api_signing.plugin_requests import RequestsAuthPluginVeracodeHMAC
from veracode_api_signing.credentials import get_credentials

import time
import csv
import os
import requests
import sys
import argparse
import datetime
from colored import Fore, Style

RESET_STYLE = Style.reset
WARNING_COLOUR=Fore.rgb(212, 105, 32)
WARNING_MESSAGE_COLOUR=Fore.rgb(255, 127, 39)
ERROR_PREFIX_COLOUR = Fore.rgb(136, 0, 21)
INFO_PREFIX_COLOUR = Fore.rgb(112, 146, 190)
INFO_SUFFIX_COLOUR = Fore.rgb(153, 217, 234)
SUCCESS_PREFIX_COLOUR = Fore.rgb(30, 215, 96)
DEBUG_PREFIX_COLOUR = Fore.rgb(255, 127, 39)

RETRY_MAX_ATTEMPTS = 10
RETRY_BASE_SECONDS = 2

IS_DEBUG = False
PERIOD_SIZE = 180
MAX_CSV_ROWS = 1000000


max_poll_attempts=100
poll_interval_seconds=15
retry_wait_seconds=1
retry_max_attempts=10

headers = {"User-Agent": "Veracode Reporting API Bulk Script"}
api_base = "https://api.veracode.{intance}"
auth = RequestsAuthPluginVeracodeHMAC()

def update_api_base():
    global api_base
    api_credential, _ = get_credentials()

    if '-' in api_credential:
        prefix = api_credential.split('-')[0]
        if len(prefix) != 8:
            raise Exception(
                'Credential {} starts with an invalid prefix'.format(api_credential))
        region_character = prefix[6].lower()
        if region_character == 'e':
            api_base = api_base.replace("{intance}", "eu", 1)
        elif region_character == 'f':
            api_base = api_base.replace("{intance}", "us", 1)
        else:
            raise Exception(
                'Credential {} contains invalid region character'.format(api_credential))
    else:
        api_base = api_base.replace("{intance}", "com", 1)

def parse_arguments():
    parser = argparse.ArgumentParser(description="Veracode Bulk Reporting API Import")
    parser.add_argument("-s", "--start_date", required=False, help="Start date for the first report in the format 'YYYY-MM-DD' (this is an update date filter, not a first found filter)")
    parser.add_argument("-e", "--end_date", required=False, help="(optional) End date for the report range in the format 'YYYY-MM-DD' (defaults to today)")
    parser.add_argument("-fs", "--first_found_start", required=False, help="Start date for the first found range in the format 'YYYY-MM-DD'")
    parser.add_argument("-fe", "--first_found_end", required=False, help="(optional) End date for the first found range in the format 'YYYY-MM-DD'")
    parser.add_argument("-ps", "--period_size", required=False, help="(optional) Size of each period for report generation (defaults to 180 days)")
    parser.add_argument("-d", "--directory", required=False, help="(optional) A directory to save the files to (defaults to current directory)")
    parser.add_argument("-a", "--application_data", required=False, help="(optional): Set to true to import additional fields from the Application Profile (defaults to false) * these additional fields are: Policy, Business Unit, Teams (comma-delimited list), and all custom fields (one per column).")
    parser.add_argument("-f", "--fields", required=False, help="(optional) Comma-delimited list of fields to include in the output files (defaults to all fields)")
    parser.add_argument("-rt", "--report_type", required=False, help="(optional) Report Type to fetch (default: findings)")
    parser.add_argument("-bn", "--base_name", required=False, help="(optional) Base csv file name (default: veracode_data_dump)")
    parser.add_argument("-st", "--scan_type", required=False, action="append", help="(optional) Scan types to fetch, takes 0 or more. (if empty, defaults to all scan types available for report type)")
    parser.add_argument("-it", "--include_tags", required=False, help="(optional) Set to TRUE to include Application Profile Tags (requires application_data)")
    parser.add_argument("-v", "--verbose", required=False, action="store_true", help="(optional) Eable verbose output")
    return parser.parse_args()


def request_report(report_parameters, report_type, attempt = 1):
    try:
        report_request_endpoint = f"{api_base}/analytics/{report_type}/report"
        if IS_DEBUG:
            print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Requesting report with endpoint: {report_request_endpoint}")
            print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Requesting report with parameters:")
            print(report_parameters)
        response = requests.post(report_request_endpoint, auth=auth, headers=headers, json=report_parameters)
        
        if response and response.ok:
            data = response.json()
            print(f'{INFO_PREFIX_COLOUR}Report initialization successful.{RESET_STYLE} Report ID: {INFO_SUFFIX_COLOUR}{data["_embedded"]["id"]}{RESET_STYLE} ')
            return data['_embedded']['id']
        else:
            print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} unable to create report {response.status_code}")
            if response and response.json():
                print(f"{WARNING_COLOUR}-- {response.json()}{RESET_STYLE}")
            if IS_DEBUG and response:
                print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} response is not ok")
                print(response)
            print()
            return None
    except:
        print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} Exception occurred while requesting report")
        if attempt < RETRY_MAX_ATTEMPTS:
            print(f"{WARNING_COLOUR}Retrying in {RETRY_BASE_SECONDS**(attempt+1)} seconds...{RESET_STYLE}")
            time.sleep(RETRY_BASE_SECONDS*(attempt+1))
            return request_report(report_parameters, report_type, attempt+1)

def get_report_results(base_name, report_id, report_type, current_start_date, end_date, directory, is_application_data, fields_to_include, list_node_name, include_tags):
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Getting report results for report ID: {report_id}, type: {report_type}, range: {current_start_date}-{end_date}")
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Result parameters: base_name={base_name}, directory={directory}, application_data={is_application_data}, fields={fields_to_include}, list_node={list_node_name}, include_tags={include_tags}")
    if not report_id:
        return
    
    for status_attempt in range(1, max_poll_attempts + 1):
        print(f"{INFO_PREFIX_COLOUR}Checking Veracode report status for date range{RESET_STYLE}: {current_start_date}-{end_date if end_date else "today"}. {WARNING_COLOUR}Attempt {status_attempt}/{max_poll_attempts}...{RESET_STYLE}")
        report_data = get_report_data(report_id, report_type, 0)

        if report_data is None:
            print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} empty report for date range {current_start_date}-{end_date}. Skipping it")
            return
        status = report_data['_embedded']['status']
        if IS_DEBUG:
            print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Report status: {status}")
            print(report_data)
        if status == "COMPLETED":
            print(f"{SUCCESS_PREFIX_COLOUR}SUCCESS:{RESET_STYLE} report fetched successfully.")
            if report_data['_embedded']['page_metadata']['total_elements'] == 0:
                print(f"{INFO_PREFIX_COLOUR} - No data found for range:{RESET_STYLE} {current_start_date}-{end_date if end_date else "today"} - Skipping")
                return
            output_file = f'{base_name} {current_start_date.strftime("%Y-%m-%d")} to {end_date.strftime("%Y-%m-%d") if end_date else datetime.date.today().strftime("%Y-%m-%d")}.csv'
            save_report_to_csv_base(os.path.join(directory, output_file), parse_flaw_list(get_findings_for_all_pages(report_id, report_type,report_data['_embedded'], list_node_name), is_application_data, include_tags), fields_to_include)
            return
        elif status == "PROCESSING" or status == "SUBMITTED":
            time.sleep(poll_interval_seconds)
        else:
            print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} unexpected report status {status} found for date range {current_start_date}-{end_date}. Skipping it")
            return
    print(f"{WARNING_COLOUR}Report timed out after {max_poll_attempts*poll_interval_seconds} seconds for range {current_start_date}-{end_date}.{RESET_STYLE} Try it later with id: {report_id}")

def get_report_data(report_id, report_type, page, attempt = 1):
    global api_base
    global headers
    global auth
    try:
        report_status_endpoint = f"{api_base}/analytics/{report_type}/report/{report_id}{f'?page={page}' if page else ''}"
        if IS_DEBUG:
            print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Fetching report with endpoint: {report_status_endpoint}")
            print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Fetching report for ID: {report_id}, page: {page}")
        response = requests.get(report_status_endpoint, auth=auth, headers=headers)

        if response.ok:
            data = response.json()
            if IS_DEBUG:
                print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Report response:")
                print(data)
            if data and data['_embedded']:
                return data
        else:
            print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} unable to fetch report for id {report_id} and page {page}")
            if response.json():
                print(f"{WARNING_COLOUR}-- {response.json()}{RESET_STYLE}")
            response.raise_for_status()
            return None
    except:
        print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} Exception occurred while fetching report for id {report_id} and page {page}")
        if attempt < RETRY_MAX_ATTEMPTS:
            print(f"{WARNING_COLOUR}Retrying in {RETRY_BASE_SECONDS**(attempt+1)} seconds...{RESET_STYLE}")
            time.sleep(RETRY_BASE_SECONDS**(attempt+1))
            return get_report_data(report_id, report_type, page, attempt+1)
        else:
            print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} Maximum retry attempts reached for report id {report_id} and page {page}. Skipping it.")
            return None

def save_report_to_csv_base(output_file, flaw_list, fields_to_include):
    if len(flaw_list) > MAX_CSV_ROWS:
        print(f"{WARNING_COLOUR}WARNING:{RESET_STYLE} The report contains {len(flaw_list)} rows, which exceeds the maximum of {MAX_CSV_ROWS}. Splitting it.")
        flaw_list_chunks = [flaw_list[i:i + MAX_CSV_ROWS] for i in range(0, len(flaw_list), MAX_CSV_ROWS)]
        for chunk_index, flaw_list_chunk in enumerate(flaw_list_chunks):
            chunk_output_file = f"{output_file[:-4]}_{chunk_index+1}.csv"
            save_report_to_csv(chunk_output_file, flaw_list_chunk, fields_to_include)
    else:
        return save_report_to_csv(output_file, flaw_list, fields_to_include)
        

def save_report_to_csv(output_file, flaw_list, fields_to_include):
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Saving report to: {output_file}")
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Saving {len(flaw_list) if flaw_list else 0} entries with fields: {fields_to_include}")
    with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
        csv_writer = csv.writer(csvfile)

        if flaw_list:
            if fields_to_include:
                csv_writer.writerow(fields_to_include)
                for entry in flaw_list:
                    csv_writer.writerow(map(lambda field_to_include: entry[field_to_include] if field_to_include in entry else "INVALID FIELD NAME", fields_to_include))
            else:
                csv_writer.writerow(flaw_list[0].keys())
                for entry in flaw_list:
                    csv_writer.writerow([value.replace('\n', ' ').replace('\r', ' ').replace('\t', '    ').replace(',', '  ') if isinstance(value, str) else value for value in entry.values()])
            print(f"{INFO_PREFIX_COLOUR}Veracode report saved to: {RESET_STYLE}{INFO_SUFFIX_COLOUR}{output_file}{RESET_STYLE}")
            print()
        else:
            print(f"{WARNING_COLOUR}No flaws found in the Veracode report.{RESET_STYLE}")
            print()

def parse_custom_fields(custom_fields):
    global application_custom_fields
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Parsing custom fields:")
        print(custom_fields)
    if not custom_fields:
        return {}
    parsed_custom_fields = {}
    for custom_field in custom_fields:
        application_custom_fields.add(custom_field["name"])
        parsed_custom_fields[custom_field["name"]] = custom_field["value"]

    return parsed_custom_fields

def parse_teams(teams_json):
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Parsing teams:")
        print(teams_json)
    teams_string = ""
    for team_json in teams_json:
        if teams_string:
            teams_string = teams_string + ", "
        teams_string = teams_string + team_json["team_name"]
    return teams_string

def parse_business_unit(business_unit_json):
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Parsing business unit:")
        print(business_unit_json)
    bu_name = business_unit_json["name"]
    if bu_name and bu_name != "Not Specified":
        return bu_name
    return ""

def parse_application(application_json):
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Parsing application profile:")
        print(application_json)
    application = {}
    profile = application_json["profile"]
    application['Teams'] = parse_teams(profile["teams"])
    application['Business Unit'] = parse_business_unit(profile["business_unit"])

    business_owners = profile["business_owners"]
    if business_owners:
        if business_owners[0]:
            owner = business_owners[0]
            application['Business Owner'] = owner["name"] if "name" in owner else ""
            application['Owner email'] = owner["email"] if "email" in owner else ""
    else:
        application['Business Owner'] = ""
        application['Owner email'] = ""

    policies = profile["policies"]
    if policies:
        application['Policy'] = policies[0]["name"]
    else:
        application['Policy'] = ""

    application["custom_fields"] =  parse_custom_fields(profile['custom_fields'])
    application['Tags'] = profile["tags"]

    return application    

def get_application(app_id, attempt=0):
    global api_base
    global headers
    global auth
    global application_dict
    global RETRY_MAX_ATTEMPTS
    global RETRY_BASE_SECONDS

    if app_id in application_dict:
        if IS_DEBUG:
            print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Returning cached application for ID: {app_id}")
        return application_dict[app_id]
    
    report_request_endpoint = f"{api_base}/appsec/v1/applications?legacy_id={app_id}"
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Fetching application with endpoint: {report_request_endpoint}")
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Fetching application for ID: {app_id}, attempt: {attempt}")
    try:
        response = requests.get(report_request_endpoint, auth=auth, headers=headers)

        if response.ok:
            data = response.json()
            if IS_DEBUG:
                print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Application response:")
                print(data)
            if "_embedded" in data:
                embedded = data["_embedded"]
                if "applications" in embedded:
                    applications = embedded["applications"]
                    if applications:
                        application = parse_application(applications[0])
                        application_dict[app_id] = application
                        return application
            application_dict[app_id] = None
            print(f"{WARNING_COLOUR}Unable to find application for ID: {RESET_STYLE}{app_id}")
        else:
            print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} unable to get application information for app {app_id}")
            if response.json():
                print(f"{WARNING_COLOUR}-- {response.json()}{RESET_STYLE}")
    except:
        if attempt < RETRY_MAX_ATTEMPTS:
            print(f"{WARNING_COLOUR}Retrying in {RETRY_BASE_SECONDS**(attempt+1)} seconds...{RESET_STYLE}")
            time.sleep(RETRY_BASE_SECONDS**(attempt+1))
            return get_application(app_id, attempt+1)
        else:
            print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} Maximum retry attempts reached for application id {app_id}. Skipping it.")
            return None

def add_custom_fields(flaw, custom_fields):
    global application_custom_fields
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Adding custom fields: {application_custom_fields}")
        print(custom_fields)
    for custom_field in application_custom_fields:
        flaw[custom_field] = ""

    if custom_fields:
        for name in custom_fields.keys():
            flaw[name] = custom_fields[name]

def parse_flaw_list(flaw_list, is_application_data, include_tags):
    global application_custom_fields
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Parsing {len(flaw_list) if flaw_list else 0} flaws; application_data={is_application_data}, include_tags={include_tags}")
    if not is_application_data:
        return flaw_list
    
    for flaw in flaw_list:
        flaw["Application"] = get_application(flaw['app_id'])

    for flaw in flaw_list:
        application = flaw["Application"]
        flaw['Teams'] = application['Teams']
        flaw['Business Unit'] = application['Business Unit']
        flaw['Business Owner'] = application['Business Owner']
        flaw['Owner email'] = application['Owner email']
        flaw['Policy'] = application['Policy']
        if include_tags:
            flaw['Tags'] = application['Tags']
        add_custom_fields(flaw, application['custom_fields'])
        del flaw["Application"]

    return flaw_list

def get_findings_for_all_pages(report_id, report_type, embedded_node, list_node_name):
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Parsing findings for report ID: {report_id}, type: {report_type}, list node: {list_node_name}")
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Embedded report node:")
        print(embedded_node)
    findings = embedded_node[list_node_name]
    if not "page_metadata" in embedded_node:
        return findings
    page_metadata = embedded_node["page_metadata"]
    current_page = page_metadata["number"]
    max_page = page_metadata["total_pages"]
    if max_page <= 1:
        return findings
    
    print(f"{INFO_PREFIX_COLOUR}Parsing additional pages for report:{RESET_STYLE} {report_id}")
    current_page = current_page + 1

    while current_page < max_page:
        print(f"{INFO_PREFIX_COLOUR}Parsing page:{RESET_STYLE} {current_page}/{max_page-1}")
        next_page = get_report_data(report_id, report_type, current_page)
        if next_page and "_embedded" in next_page and list_node_name in next_page["_embedded"]:
            findings = findings + next_page["_embedded"][list_node_name]
        current_page = current_page + 1

    return findings


def get_report_for_dates(base_name, current_start_date, end_date, first_found_start, first_found_end, directory, is_application_data, report_type, scan_types, fields_to_include, is_ending_on_today, include_tags):
    end_date_for_period = current_start_date + datetime.timedelta(days=PERIOD_SIZE)
    if end_date_for_period >= end_date:
        if is_ending_on_today:
            end_date_for_period = None
        else:
            end_date_for_period = end_date

    is_findings_report = not report_type or report_type.strip().lower() == "findings"

    report_parameters = {"policy_sandbox": "Policy"}
    report_start_date = current_start_date.strftime("%Y-%m-%d")
    report_end_date = (f'{end_date_for_period.strftime("%Y-%m-%d")} 23:59:59') if end_date_for_period else None
    is_audit_report = False
    if report_type and report_type.strip().lower() == "audit":
        report_parameters = {}
        is_audit_report = True
        report_parameters["start_date"] = report_start_date
        list_node_name = "audit_logs"
        if report_end_date:
            report_parameters["end_date"] = report_end_date
    elif report_type and report_type.strip().lower() == "deletedscans":
        report_parameters["deletion_start_date"] = report_start_date
        if report_end_date:
            report_parameters["deletion_end_date"] = report_end_date
    else:
        report_parameters["last_updated_start_date"] = report_start_date
        if report_end_date:
            report_parameters["last_updated_end_date"] = report_end_date
        if first_found_start:
            report_parameters["first_found_start_date"] = first_found_start
        if first_found_end:
            report_parameters["first_found_end_date"] = first_found_end

    if is_findings_report:
        report_parameters["scan_type"] = ["Static Analysis", "Dynamic Analysis", "Manual Analysis", "SCA"]
        list_node_name = "findings"
    elif not is_audit_report:
        report_parameters["scan_type"] = ["Static Analysis", "Dynamic Analysis"]
        list_node_name = "scans" if report_type.strip().lower() == "scans" else "deleted_scans"
    if scan_types and not is_audit_report:
        report_parameters["scan_type"] = scan_types

    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Requesting report for dates: {current_start_date}-{end_date_for_period}")
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Report parameters:")
        print(report_parameters)
    get_report_results(base_name, request_report(report_parameters, report_type), report_type, current_start_date, end_date_for_period, directory, is_application_data, fields_to_include, list_node_name, include_tags)
    return end_date_for_period

def get_all_reports(base_name, start_date, end_date, first_found_start, first_found_end, directory, is_application_data, report_type, scan_types, fields_to_include, include_tags):
    passed_scan_types = scan_types

    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Running get_all_reports with parameters:")
        print({"base_name": base_name, "start_date": start_date, "end_date": end_date, "first_found_start": first_found_start, "first_found_end": first_found_end, "directory": directory, "application_data": is_application_data, "report_type": report_type, "scan_types": scan_types, "fields": fields_to_include, "include_tags": include_tags})

    supported_scan_types = ["Static Analysis", "Dynamic Analysis", "Manual Analysis", "SCA"] if report_type == "findings" else ["Static Analysis", "Dynamic Analysis"]
    if scan_types:        
        has_error = False
        for scan_type in scan_types:
            if not scan_type in supported_scan_types:
                print(f"{ERROR_PREFIX_COLOUR}Scan Type {scan_type} is invalid.{RESET_STYLE} {report_type} reports only support these scan types: {str(supported_scan_types)}")
                has_error = True
        if has_error:
            sys.exit(-1)
    else:
        scan_types = supported_scan_types

    current_start_date = datetime.datetime.strptime(start_date, "%Y-%m-%d").date()
    if not end_date:
        end_date = datetime.date.today()
        is_ending_on_today = True
    else:
        end_date = datetime.datetime.strptime(end_date, "%Y-%m-%d").date()
        is_ending_on_today = False
    if current_start_date >= end_date:
        current_start_date = current_start_date - datetime.timedelta(days=4)

    print(f"{INFO_PREFIX_COLOUR}Running with parameters:{RESET_STYLE}")
    print(f"    Base Name: {base_name if base_name else "veracode_data_dump (default)"}")
    print(f"    Start Date: {current_start_date}")
    print(f"    End Date: {end_date if end_date else "TODAY (default)"}")
    print(f"    First Found Start Date: {first_found_start if first_found_start else "NONE (default)"}")
    print(f"    First Found End Date: {first_found_end if first_found_end else "NONE (default)"}")
    print(f"    Target Directory: {directory if directory else ".// (default)"}")
    print(f"    Application Data: {str(is_application_data) if is_application_data else "FALSE (default)"}")
    print(f"    Report Type: {report_type if report_type else "Findings (default)"}")
    print(f"    Scan Types: {str(passed_scan_types) if passed_scan_types else "ALL (default)"}")
    print(f"    Fields to Include: {str(fields_to_include) if fields_to_include else "ALL (default)"}")
    print(f"    Include Tags: {str(include_tags) if include_tags else "FALSE (default)"}")
    print(f"    Period Size: {str(PERIOD_SIZE) if PERIOD_SIZE else "FALSE (default)"}")
    print()

    if not directory:
        directory = './/'
    
    if not base_name:
        base_name = "veracode_data_dump"

    os.makedirs(directory, exist_ok=True)

    while current_start_date and current_start_date < end_date:
        if IS_DEBUG:
            print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Processing report period starting at: {current_start_date}")
        current_start_date = get_report_for_dates(base_name, current_start_date, end_date, first_found_start, first_found_end, directory, is_application_data, report_type, scan_types, fields_to_include, is_ending_on_today, include_tags)

def main():
    args = parse_arguments()
    base_name = args.base_name
    start_date = args.start_date
    directory = args.directory
    is_application_data = args.application_data
    end_date = args.end_date
    fields_to_include = args.fields
    report_type = args.report_type if args.report_type else "findings"
    scan_types = args.scan_type
    include_tags = args.include_tags
    first_found_start = args.first_found_start
    first_found_end = args.first_found_end
    global IS_DEBUG
    global PERIOD_SIZE
    IS_DEBUG = args.verbose
    PERIOD_SIZE = args.period_size if args.period_size else 180 #approximately 6 months, which is the range limit for the Veracode Reporting API


    if PERIOD_SIZE > 180:
        print(f"{ERROR_PREFIX_COLOUR}ERROR:{RESET_STYLE} Period size cannot be greater than 180 days.")
        sys.exit(-1)
    if IS_DEBUG:
        print(f"{DEBUG_PREFIX_COLOUR}DEBUG:{RESET_STYLE} Main arguments:")
        print(args)

    if not start_date and not first_found_start:
        print(f"{ERROR_PREFIX_COLOUR}You must specify a start date or a first found start date.{RESET_STYLE}")
        sys.exit(-1)
    if first_found_start and start_date:
        print(f"{ERROR_PREFIX_COLOUR}You cannot specify both a start date and a first found start date.{RESET_STYLE}")
        sys.exit(-1)
    if first_found_start:
        start_date = first_found_start

    if not end_date:
        end_date = datetime.date.today().strftime("%Y-%m-%d")

    if not first_found_end and first_found_start:
        first_found_end = end_date

    if not report_type:
        report_type = "findings"
    else:
        report_type = report_type.strip().lower()
        supported_report_types = ["findings", "scans", "deletedscans", "audit"]
        if not report_type in supported_report_types:
            print(f"{ERROR_PREFIX_COLOUR}Report Type {report_type} is invalid, supported types are:{RESET_STYLE} {str(supported_report_types)}")
            sys.exit(-1)

    update_api_base()
    get_all_reports(base_name, start_date, end_date, first_found_start, first_found_end, directory, is_application_data, report_type, scan_types, list(map(lambda field: field.strip(), fields_to_include.split(","))) if fields_to_include else None, include_tags)

if __name__ == "__main__":
    main()
