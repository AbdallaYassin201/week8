from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timezone

db = SQLAlchemy()

class Log(db.Model):
    __tablename__ = 'logs'
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, index=True)
    source_ip = db.Column(db.String(45), index=True)
    destination_ip = db.Column(db.String(45))
    event_type = db.Column(db.String(50), index=True)
    severity = db.Column(db.String(20))
    raw_message = db.Column(db.Text)
    parsed_data = db.Column(db.JSON)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    threat_alerts = db.relationship('ThreatAlert', backref='log', lazy=True)

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'source_ip': self.source_ip,
            'destination_ip': self.destination_ip,
            'event_type': self.event_type,
            'severity': self.severity,
            'raw_message': self.raw_message,
            'parsed_data': self.parsed_data,
            'created_at': self.created_at.isoformat()
        }

class ThreatAlert(db.Model):
    __tablename__ = 'threat_alerts'
    id = db.Column(db.Integer, primary_key=True)
    log_id = db.Column(db.Integer, db.ForeignKey('logs.id'), nullable=True, index=True)
    threat_type = db.Column(db.String(100))
    threat_score = db.Column(db.Integer, default=0)
    severity = db.Column(db.String(20), index=True)   # <-- typo fixed
    description = db.Column(db.Text)
    is_resolved = db.Column(db.Boolean, default=False, index=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    def to_dict(self):
        return {
            'id': self.id,
            'log_id': self.log_id,
            'threat_type': self.threat_type,
            'threat_score': self.threat_score,
            'severity': self.severity,
            'description': self.description,
            'is_resolved': self.is_resolved,
            'created_at': self.created_at.isoformat()
        }

class Blacklist(db.Model):
    __tablename__ = 'blacklist'
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False)
    reason = db.Column(db.String(255))
    added_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))