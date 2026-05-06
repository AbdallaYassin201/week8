from models import db, Log, ThreatAlert
from threat_detector import detector
from datetime import datetime, timezone
from flask import current_app

socketio = None

def init_socketio(sio):
    global socketio
    socketio = sio

def emit_new_log(log_dict):
    if socketio is None:
        raise RuntimeError('SocketIO has not been initialized')
    socketio.emit('new_log', log_dict)

def emit_threat_alert(alert_dict):
    if socketio is None:
        raise RuntimeError('SocketIO has not been initialized')
    socketio.emit('threat_alert', alert_dict)

def process_and_emit(log_data):
    """Save log, run detection, emit events."""
    with current_app.app_context():
        new_log = Log(
            timestamp=log_data['timestamp'],
            source_ip=log_data['source_ip'],
            destination_ip=log_data['destination_ip'],
            event_type=log_data['event_type'],
            severity=log_data['severity'],
            raw_message=log_data['raw_message'],
            parsed_data=log_data['parsed_data']
        )
        db.session.add(new_log)
        db.session.commit()
        log_dict = new_log.to_dict()
        emit_new_log(log_dict)

        threat_data = detector.process_log(log_data)
        if threat_data:
            alert = ThreatAlert(
                log_id=new_log.id,
                threat_type=threat_data['threat_type'],
                threat_score=threat_data['threat_score'],
                severity=threat_data['severity'],
                description=threat_data['description'],
                is_resolved=False
            )
            db.session.add(alert)
            db.session.commit()
            alert_dict = alert.to_dict()
            alert_dict['source_ip'] = threat_data['source_ip']
            alert_dict['timestamp'] = threat_data['timestamp'].isoformat()
            emit_threat_alert(alert_dict)