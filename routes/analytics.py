from flask import Blueprint, request, jsonify
from models import db, Log, ThreatAlert
from datetime import datetime, timedelta

analytics_bp = Blueprint('analytics', __name__)

@analytics_bp.route('/api/analytics/timeline', methods=['GET'])
def timeline():
    interval = request.args.get('interval', 'hour')
    range_hours = request.args.get('range', 24, type=int)
    now = datetime.utcnow()
    start = now - timedelta(hours=range_hours)

    logs = Log.query.filter(Log.created_at >= start).all()
    threats = ThreatAlert.query.filter(ThreatAlert.created_at >= start).all()

    def bucket_time(dt):
        if interval == 'day':
            return dt.replace(hour=0, minute=0, second=0, microsecond=0)
        return dt.replace(minute=0, second=0, microsecond=0)

    data = {}
    for log in logs:
        bucket = bucket_time(log.created_at)
        key = bucket.strftime('%Y-%m-%dT%H:%M:%S')
        # Fixed: setdefault (not setdefault)
        data.setdefault(key, {'events': 0, 'threats': 0})
        data[key]['events'] += 1

    for threat in threats:
        bucket = bucket_time(threat.created_at)
        key = bucket.strftime('%Y-%m-%dT%H:%M:%S')
        data.setdefault(key, {'events': 0, 'threats': 0})
        data[key]['threats'] += 1

    timeline = [{'timestamp': k, **v} for k, v in sorted(data.items())]
    return jsonify(timeline)

@analytics_bp.route('/api/analytics/top-sources', methods=['GET'])
def top_sources():
    limit = request.args.get('limit', 10, type=int)
    results = db.session.query(
        Log.source_ip,
        db.func.count(ThreatAlert.id).label('count')
    ).join(ThreatAlert, ThreatAlert.log_id == Log.id).group_by(Log.source_ip).order_by(db.func.count(ThreatAlert.id).desc()).limit(limit).all()
    return jsonify([{'ip': ip, 'alert_count': cnt} for ip, cnt in results])