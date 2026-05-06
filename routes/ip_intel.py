from flask import Blueprint, request, jsonify
from models import db, ThreatAlert, Blacklist, Log
from threat_detector import detector

ip_bp = Blueprint('ip_intel', __name__)

@ip_bp.route('/api/ip/<ip>/info', methods=['GET'])
def ip_info(ip):
    alerts = ThreatAlert.query.join(Log, ThreatAlert.log_id == Log.id).filter(
        (Log.source_ip == ip) | (Log.destination_ip == ip)
    ).all()
    logs = Log.query.filter(
        (Log.source_ip == ip) | (Log.destination_ip == ip)
    ).order_by(Log.created_at.desc()).limit(20).all()
    blacklisted = Blacklist.query.filter_by(ip_address=ip).first() is not None
    return jsonify({
        'ip': ip,
        'blacklisted': blacklisted,
        'total_alerts': len(alerts),
        'alert_severity_count': {
            'critical': sum(1 for a in alerts if a.severity == 'critical'),
            'high': sum(1 for a in alerts if a.severity == 'high'),
            'medium': sum(1 for a in alerts if a.severity == 'medium'),
            'low': sum(1 for a in alerts if a.severity == 'low')
        },
        'recent_logs': [log.to_dict() for log in logs]
    })

@ip_bp.route('/api/ip/blacklist', methods=['POST'])
def blacklist_ip():
    data = request.get_json()
    ip = data.get('ip')
    reason = data.get('reason', 'manual')
    if not ip:
        return jsonify({'error': 'IP required'}), 400
    if Blacklist.query.filter_by(ip_address=ip).first():
        return jsonify({'status': 'already blacklisted'})
    entry = Blacklist(ip_address=ip, reason=reason)
    db.session.add(entry)
    db.session.commit()
    detector.add_blacklisted_ip(ip)
    return jsonify({'status': 'blacklisted', 'ip': ip}), 201