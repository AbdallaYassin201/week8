import re
from datetime import datetime

def parse_timestamp(ts_str):
    formats = [
        '%Y-%m-%d %H:%M:%S',
        '%Y-%m-%dT%H:%M:%S',
        '%b %d %H:%M:%S',
        '%Y-%m-%d %H:%M:%S.%f',
        '%d/%b/%Y:%H:%M:%S %z'
    ]
    for fmt in formats:
        try:
            return datetime.strptime(ts_str.strip(), fmt)
        except ValueError:
            continue
    return datetime.utcnow()

def parse_log(raw_message, log_type='generic'):
    parsed = {
        'timestamp': datetime.utcnow(),
        'source_ip': '0.0.0.0',
        'destination_ip': '0.0.0.0',
        'destination_port': None,   # Added for port-scan detection
        'event_type': log_type,
        'severity': 'low',
        'raw_message': raw_message,
        'parsed_data': {}
    }

    if log_type == 'pfsense':
        parts = raw_message.split(',')
        if len(parts) >= 7:
            parsed['timestamp'] = parse_timestamp(parts[0]) if parts[0] else datetime.utcnow()
            parsed['source_ip'] = parts[5]
            parsed['destination_ip'] = parts[6]
            action = parts[4] if len(parts) > 4 else ''
            parsed['event_type'] = 'firewall_block' if 'block' in action.lower() else 'firewall_pass'
            parsed['severity'] = 'high' if 'block' in action.lower() else 'low'
            parsed['parsed_data'] = {'rule': parts[3] if len(parts) > 3 else ''}

    elif 'failed password' in raw_message.lower():
        parsed['event_type'] = 'failed_login'
        parsed['severity'] = 'medium'
        ip_match = re.search(r'from (\d+\.\d+\.\d+\.\d+)', raw_message)
        if ip_match:
            parsed['source_ip'] = ip_match.group(1)
        parsed['parsed_data'] = {'service': 'ssh' if 'sshd' in raw_message.lower() else 'auth'}

    elif log_type == 'network':
        parsed['event_type'] = 'connection'
        ip_matches = re.findall(r'\d+\.\d+\.\d+\.\d+', raw_message)
        if len(ip_matches) >= 2:
            parsed['source_ip'] = ip_matches[0]
            parsed['destination_ip'] = ip_matches[1]
        # extract port if present (e.g., ":443")
        port_match = re.search(r':(\d{1,5})', raw_message)
        if port_match:
            parsed['destination_port'] = int(port_match.group(1))
        parsed['severity'] = 'low'

    return parsed