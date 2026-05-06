from flask import Blueprint, request, jsonify
from models import db, ThreatAlert
from datetime import datetime

threats_bp = Blueprint('threats', __name__)

@threats_bp.route('/api/threats', methods=['GET'])
def get_threats():
    severity = request.args.get('severity')
    from_date = request.args.get('from_date')
    to_date = request.args.get('to_date')
    query = ThreatAlert.query
    if severity:
        query = query.filter_by(severity=severity)
    if from_date:
        query = query.filter(ThreatAlert.created_at >= datetime.fromisoformat(from_date))
    if to_date:
        query = query.filter(ThreatAlert.created_at <= datetime.fromisoformat(to_date))
    threats = query.order_by(ThreatAlert.created_at.desc()).all()
    return jsonify([t.to_dict() for t in threats])

@threats_bp.route('/api/threats/<int:threat_id>', methods=['GET'])
def threat_detail(threat_id):
    alert = ThreatAlert.query.get_or_404(threat_id)
    return jsonify(alert.to_dict())

@threats_bp.route('/api/threats/<int:threat_id>/resolve', methods=['POST'])
def resolve_threat(threat_id):
    alert = ThreatAlert.query.get_or_404(threat_id)
    alert.is_resolved = True
    db.session.commit()
    return jsonify({'status': 'resolved', 'id': threat_id})

@threats_bp.route('/api/threats/stats', methods=['GET'])
def threat_stats():
    from sqlalchemy import func
    sev = db.session.query(ThreatAlert.severity, func.count(ThreatAlert.id)).group_by(ThreatAlert.severity).all()
    typ = db.session.query(ThreatAlert.threat_type, func.count(ThreatAlert.id)).group_by(ThreatAlert.threat_type).all()
    stats = {
        'by_severity': {s: c for s, c in sev},
        'by_type': {t: c for t, c in typ},
        'total_unresolved': ThreatAlert.query.filter_by(is_resolved=False).count()
    }
    return jsonify(stats)