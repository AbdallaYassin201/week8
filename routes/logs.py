from flask import Blueprint, request, jsonify
from models import db, Log
from log_parser import parse_log
from datetime import datetime

logs_bp = Blueprint('logs', __name__)

@logs_bp.route('/api/ingest/log', methods=['POST'])
def ingest_log():
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    raw = data.get('raw_message', '')
    log_type = data.get('log_type', 'generic')
    parsed = parse_log(raw, log_type)
    for field in ['timestamp', 'source_ip', 'destination_ip', 'event_type', 'severity']:
        if field in data:
            if field == 'timestamp':
                parsed[field] = datetime.fromisoformat(data[field])
            else:
                parsed[field] = data[field]
    from socket_events import process_and_emit
    process_and_emit(parsed)
    return jsonify({'status': 'log ingested'}), 201

@logs_bp.route('/api/logs/recent', methods=['GET'])
def recent_logs():
    limit = request.args.get('limit', 100, type=int)
    logs = Log.query.order_by(Log.created_at.desc()).limit(limit).all()
    return jsonify([log.to_dict() for log in logs])