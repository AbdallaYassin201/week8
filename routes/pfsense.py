from flask import Blueprint, request, jsonify
from models import Log
from log_parser import parse_log

pfsense_bp = Blueprint('pfsense', __name__)

@pfsense_bp.route('/api/ingest/pfsense', methods=['POST'])
def ingest_pfsense():
    data = request.get_json()
    if not data or 'raw' not in data:
        return jsonify({'error': 'raw field required'}), 400
    parsed = parse_log(data['raw'], log_type='pfsense')
    from socket_events import process_and_emit
    process_and_emit(parsed)
    return jsonify({'status': 'pfsense ingested'}), 201

@pfsense_bp.route('/api/pfsense/firewall-rules', methods=['GET'])
def firewall_rules():
    logs = Log.query.filter(Log.event_type.in_(['firewall_block', 'firewall_pass'])).all()
    rule_counts = {}
    for log in logs:
        rule = (log.parsed_data or {}).get('rule')
        if rule:
            rule_counts[rule] = rule_counts.get(rule, 0) + 1
    return jsonify([{'rule': rule, 'hit_count': cnt} for rule, cnt in rule_counts.items()])