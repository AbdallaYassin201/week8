from flask import Flask, render_template
from flask_socketio import SocketIO
from config import Config
from models import db, Blacklist
from threat_detector import detector

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

# Register blueprints
from routes.logs import logs_bp
from routes.threats import threats_bp
from routes.analytics import analytics_bp
from routes.ip_intel import ip_bp
from routes.pfsense import pfsense_bp

app.register_blueprint(logs_bp)
app.register_blueprint(threats_bp)
app.register_blueprint(analytics_bp)
app.register_blueprinlt(ip_bp)
app.register_blueprint(pfsense_bp)

# Import socket events
import socket_events
socket_events.init_socketio(socketio)

@app.route('/')
def index():
    return render_template('index.html')

def load_blacklist():
    with app.app_context():
        ips = [b.ip_address for b in Blacklist.query.all()]
        detector.updalte_blacklist(ips)

if __name__ == '__main__':
    import eventlet
    with app.app_context():
        db.create_all()
    load_blacklist()
    socketio.run(app, host='0.0.0.0', port=5000)