"""
AI-Enhanced Threat Detection System - Real-Time Detection Engine
Orchestrates event processing, ML prediction, and automated responses
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional
import json
import threading
import time

# Import from previous modules
# from threat_detection_db import ThreatDetectionDB
# from ml_threat_models import (
#     AuthenticationAttackDetector,
#     ApplicationAttackDetector,
#     InsiderThreatDetector
# )


class ThreatResponseSystem:
    """Handles automated responses to detected threats"""
    
    def __init__(self, db):
        self.db = db
        self.response_rules = self.load_default_rules()
    
    def load_default_rules(self):
        """Define default response rules"""
        return {
            'brute_force': {
                'high': ['block_ip', 'alert_admin'],
                'medium': ['rate_limit', 'alert_security'],
                'low': ['log_only']
            },
            'credential_stuffing': {
                'high': ['block_ip', 'alert_admin'],
                'medium': ['rate_limit', 'alert_security'],
                'low': ['log_only']
            },
            'sql_injection': {
                'high': ['block_ip', 'block_endpoint', 'alert_admin'],
                'medium': ['block_ip', 'alert_security'],
                'low': ['alert_security']
            },
            'xss': {
                'high': ['block_ip', 'alert_admin'],
                'medium': ['sanitize_input', 'alert_security'],
                'low': ['alert_security']
            },
            'command_injection': {
                'high': ['block_ip', 'block_endpoint', 'alert_admin', 'emergency_lockdown'],
                'medium': ['block_ip', 'alert_admin'],
                'low': ['alert_security']
            },
            'data_exfiltration': {
                'high': ['block_user', 'alert_admin', 'freeze_account'],
                'medium': ['rate_limit_user', 'alert_security'],
                'low': ['monitor_user']
            },
            'anomalous_user_behavior': {
                'high': ['alert_security', 'require_mfa'],
                'medium': ['monitor_user'],
                'low': ['log_only']
            },
            'rate_limit_abuse': {
                'high': ['block_ip', 'alert_security'],
                'medium': ['rate_limit'],
                'low': ['log_only']
            }
        }
    
    def determine_severity(self, threat_type, confidence):
        """Determine threat severity based on type and confidence"""
        if confidence >= 0.8:
            return 'high'
        elif confidence >= 0.5:
            return 'medium'
        else:
            return 'low'
    
    def execute_response(self, threat_id, threat_type, severity, source_ip, target=None, user_id=None):
        """Execute automated response actions"""
        actions = self.response_rules.get(threat_type, {}).get(severity, ['log_only'])
        
        executed_actions = []
        for action in actions:
            success = False
            details = ""
            
            if action == 'block_ip' and source_ip:
                self.block_ip(source_ip, threat_type)
                success = True
                details = f"IP {source_ip} blocked for {threat_type}"
            
            elif action == 'rate_limit' and source_ip:
                success = self.apply_rate_limit(source_ip)
                details = f"Rate limit applied to {source_ip}"
            
            elif action == 'block_endpoint' and target:
                success = self.block_endpoint(target)
                details = f"Endpoint {target} temporarily blocked"
            
            elif action == 'alert_admin':
                success = self.send_alert('admin', threat_type, severity, details)
                details = "Admin alert sent"
            
            elif action == 'alert_security':
                success = self.send_alert('security', threat_type, severity, details)
                details = "Security team alert sent"
            
            elif action == 'block_user' and user_id:
                success = self.block_user(user_id)
                details = f"User {user_id} account blocked"
            
            elif action == 'freeze_account' and user_id:
                success = self.freeze_account(user_id)
                details = f"User {user_id} account frozen pending investigation"
            
            elif action == 'require_mfa' and user_id:
                success = self.require_mfa(user_id)
                details = f"MFA required for user {user_id}"
            
            elif action == 'monitor_user' and user_id:
                success = self.enable_monitoring(user_id)
                details = f"Enhanced monitoring enabled for user {user_id}"
            
            elif action == 'log_only':
                success = True
                details = "Threat logged for review"
            
            # Log the action
            self.db.log_response_action(
                threat_id=threat_id,
                action_type=action,
                target=source_ip or user_id or target,
                success=success,
                details=details
            )
            
            executed_actions.append({
                'action': action,
                'success': success,
                'details': details
            })
        
        return executed_actions
    
    def block_ip(self, ip_address, reason, duration_minutes=60):
        """Block an IP address"""
        self.db.block_ip(ip_address, reason, duration_minutes)
        print(f"[RESPONSE] IP {ip_address} blocked for {duration_minutes} minutes - Reason: {reason}")
        return True
    
    def apply_rate_limit(self, ip_address):
        """Apply rate limiting to IP"""
        # In production, this would integrate with your web server/firewall
        print(f"[RESPONSE] Rate limit applied to {ip_address}")
        return True
    
    def block_endpoint(self, endpoint):
        """Temporarily block an endpoint"""
        # In production, this would integrate with your API gateway
        print(f"[RESPONSE] Endpoint {endpoint} temporarily blocked")
        return True
    
    def send_alert(self, recipient, threat_type, severity, details):
        """Send alert to admin/security team"""
        # In production, this would send email, Slack, PagerDuty, etc.
        print(f"[ALERT] To: {recipient} | Severity: {severity} | Type: {threat_type}")
        print(f"[ALERT] Details: {details}")
        return True
    
    def block_user(self, user_id):
        """Block a user account"""
        print(f"[RESPONSE] User account {user_id} blocked")
        return True
    
    def freeze_account(self, user_id):
        """Freeze user account pending investigation"""
        print(f"[RESPONSE] User account {user_id} frozen")
        return True
    
    def require_mfa(self, user_id):
        """Require MFA for user"""
        print(f"[RESPONSE] MFA now required for user {user_id}")
        return True
    
    def enable_monitoring(self, user_id):
        """Enable enhanced monitoring for user"""
        print(f"[RESPONSE] Enhanced monitoring enabled for user {user_id}")
        return True


class ThreatDetectionEngine:
    """Main detection engine that orchestrates all components"""
    
    def __init__(self, db_path="threat_detection.db"):
        # Initialize database
        from threat_detection_db import ThreatDetectionDB
        self.db = ThreatDetectionDB(db_path)
        
        # Initialize ML models
        from ml_threat_models import (
            AuthenticationAttackDetector,
            ApplicationAttackDetector,
            InsiderThreatDetector
        )
        self.auth_detector = AuthenticationAttackDetector()
        self.app_detector = ApplicationAttackDetector()
        self.insider_detector = InsiderThreatDetector()
        
        # Initialize response system
        self.response_system = ThreatResponseSystem(self.db)
        
        # Configuration
        self.time_window_minutes = 10
        self.auto_response_enabled = True
        
        print("[ENGINE] Threat Detection Engine initialized")
    
    def train_models(self, days_of_history=30):
        """Train ML models on historical data"""
        print(f"[TRAINING] Training models on {days_of_history} days of historical data...")
        
        # Get historical data
        cutoff = datetime.now() - timedelta(days=days_of_history)
        
        # Train authentication model
        cursor = self.db.conn.cursor()
        cursor.execute("""
            SELECT * FROM auth_events 
            WHERE timestamp > ?
            ORDER BY timestamp
        """, (cutoff.isoformat(),))
        auth_events = [dict(row) for row in cursor.fetchall()]
        
        if len(auth_events) > 0:
            self.auth_detector.train(auth_events)
        
        # Train insider threat model
        cursor.execute("""
            SELECT * FROM user_behavior 
            WHERE timestamp > ?
            ORDER BY timestamp
        """, (cutoff.isoformat(),))
        user_behaviors = [dict(row) for row in cursor.fetchall()]
        
        if len(user_behaviors) > 0:
            self.insider_detector.train(user_behaviors)
        
        print("[TRAINING] Model training complete")
    
    def process_auth_event(self, username, ip_address, success, **kwargs):
        """Process an authentication event"""
        # Check if IP is already blocked
        if self.db.is_ip_blocked(ip_address):
            print(f"[BLOCKED] Authentication attempt from blocked IP: {ip_address}")
            return {'blocked': True, 'reason': 'IP blocked'}
        
        # Log the event
        event_id = self.db.log_auth_event(
            username=username,
            ip_address=ip_address,
            success=success,
            **kwargs
        )
        
        # Get recent events for context
        recent_events = self.db.get_recent_auth_failures(
            ip_address=ip_address,
            minutes=self.time_window_minutes
        )
        
        # Get the event we just logged
        cursor = self.db.conn.cursor()
        cursor.execute("SELECT * FROM auth_events WHERE id = ?", (event_id,))
        current_event = dict(cursor.fetchone())
        
        # Run detection
        prediction = self.auth_detector.predict(current_event, recent_events)
        
        if prediction['detected']:
            # Log threat
            threat_id = self.db.log_threat(
                threat_type=prediction['threat_type'],
                severity=self.response_system.determine_severity(
                    prediction['threat_type'],
                    prediction['confidence']
                ),
                source_ip=ip_address,
                target=username,
                description=prediction['details'],
                confidence_score=prediction['confidence'],
                model_used='auth_detector',
                raw_data=json.dumps(current_event)
            )
            
            # Log ML prediction
            self.db.log_prediction(
                event_id=event_id,
                event_type='authentication',
                model_name='auth_detector',
                prediction=prediction['threat_type'],
                confidence=prediction['confidence']
            )
            
            print(f"[THREAT DETECTED] {prediction['threat_type']} - Confidence: {prediction['confidence']:.2f}")
            print(f"[THREAT DETECTED] {prediction['details']}")
            
            # Execute automated response
            if self.auto_response_enabled:
                severity = self.response_system.determine_severity(
                    prediction['threat_type'],
                    prediction['confidence']
                )
                actions = self.response_system.execute_response(
                    threat_id=threat_id,
                    threat_type=prediction['threat_type'],
                    severity=severity,
                    source_ip=ip_address,
                    target=username
                )
                
                return {
                    'threat_detected': True,
                    'threat_id': threat_id,
                    'threat_type': prediction['threat_type'],
                    'confidence': prediction['confidence'],
                    'actions_taken': actions
                }
        
        return {'threat_detected': False}
    
    def process_app_event(self, ip_address, endpoint, method, **kwargs):
        """Process an application event"""
        # Check if IP is blocked
        if self.db.is_ip_blocked(ip_address):
            print(f"[BLOCKED] Request from blocked IP: {ip_address}")
            return {'blocked': True, 'reason': 'IP blocked'}
        
        # Log the event
        event_id = self.db.log_app_event(
            ip_address=ip_address,
            endpoint=endpoint,
            method=method,
            **kwargs
        )
        
        # Get recent events for context
        cursor = self.db.conn.cursor()
        cursor.execute("""
            SELECT * FROM app_events 
            WHERE ip_address = ? 
            AND timestamp > datetime('now', '-{} minutes')
            ORDER BY timestamp DESC
        """.format(self.time_window_minutes), (ip_address,))
        recent_events = [dict(row) for row in cursor.fetchall()]
        
        # Get current event
        cursor.execute("SELECT * FROM app_events WHERE id = ?", (event_id,))
        current_event = dict(cursor.fetchone())
        
        # Run detection
        prediction = self.app_detector.predict(current_event, recent_events)
        
        if prediction['detected']:
            # Log threat
            threat_id = self.db.log_threat(
                threat_type=prediction['threat_type'],
                severity=self.response_system.determine_severity(
                    prediction['threat_type'],
                    prediction['confidence']
                ),
                source_ip=ip_address,
                target=endpoint,
                description=prediction['details'],
                confidence_score=prediction['confidence'],
                model_used='app_detector',
                raw_data=json.dumps(current_event)
            )
            
            # Log ML prediction
            self.db.log_prediction(
                event_id=event_id,
                event_type='application',
                model_name='app_detector',
                prediction=prediction['threat_type'],
                confidence=prediction['confidence']
            )
            
            print(f"[THREAT DETECTED] {prediction['threat_type']} - Confidence: {prediction['confidence']:.2f}")
            print(f"[THREAT DETECTED] {prediction['details']}")
            
            # Execute automated response
            if self.auto_response_enabled:
                severity = self.response_system.determine_severity(
                    prediction['threat_type'],
                    prediction['confidence']
                )
                actions = self.response_system.execute_response(
                    threat_id=threat_id,
                    threat_type=prediction['threat_type'],
                    severity=severity,
                    source_ip=ip_address,
                    target=endpoint
                )
                
                return {
                    'threat_detected': True,
                    'threat_id': threat_id,
                    'threat_type': prediction['threat_type'],
                    'confidence': prediction['confidence'],
                    'actions_taken': actions
                }
        
        return {'threat_detected': False}
    
    def process_user_behavior(self, user_id, action_type, **kwargs):
        """Process a user behavior event"""
        # Log the behavior
        behavior_id = self.db.log_user_behavior(
            user_id=user_id,
            action_type=action_type,
            **kwargs
        )
        
        # Get current behavior
        cursor = self.db.conn.cursor()
        cursor.execute("SELECT * FROM user_behavior WHERE id = ?", (behavior_id,))
        current_behavior = dict(cursor.fetchone())
        
        # Run detection
        prediction = self.insider_detector.predict(current_behavior)
        
        if prediction['detected']:
            # Log threat
            threat_id = self.db.log_threat(
                threat_type=prediction['threat_type'],
                severity=self.response_system.determine_severity(
                    prediction['threat_type'],
                    prediction['confidence']
                ),
                target=user_id,
                description=prediction['details'],
                confidence_score=prediction['confidence'],
                model_used='insider_detector',
                raw_data=json.dumps(current_behavior)
            )
            
            # Log ML prediction
            self.db.log_prediction(
                event_id=behavior_id,
                event_type='user_behavior',
                model_name='insider_detector',
                prediction=prediction['threat_type'],
                confidence=prediction['confidence']
            )
            
            print(f"[THREAT DETECTED] {prediction['threat_type']} - Confidence: {prediction['confidence']:.2f}")
            print(f"[THREAT DETECTED] {prediction['details']}")
            
            # Execute automated response
            if self.auto_response_enabled:
                severity = self.response_system.determine_severity(
                    prediction['threat_type'],
                    prediction['confidence']
                )
                actions = self.response_system.execute_response(
                    threat_id=threat_id,
                    threat_type=prediction['threat_type'],
                    severity=severity,
                    source_ip=None,
                    user_id=user_id
                )
                
                return {
                    'threat_detected': True,
                    'threat_id': threat_id,
                    'threat_type': prediction['threat_type'],
                    'confidence': prediction['confidence'],
                    'actions_taken': actions
                }
        
        return {'threat_detected': False}
    
    def get_dashboard_stats(self):
        """Get statistics for dashboard"""
        stats = {
            'threats_24h': self.db.get_threat_statistics(hours=24),
            'top_attacking_ips': self.db.get_top_attacking_ips(limit=10),
            'total_threats': 0,
            'high_severity': 0,
            'medium_severity': 0,
            'low_severity': 0
        }
        
        # Count by severity
        cursor = self.db.conn.cursor()
        cursor.execute("""
            SELECT severity, COUNT(*) as count 
            FROM threats 
            WHERE timestamp > datetime('now', '-24 hours')
            GROUP BY severity
        """)
        
        for row in cursor.fetchall():
            stats['total_threats'] += row['count']
            if row['severity'] == 'high':
                stats['high_severity'] = row['count']
            elif row['severity'] == 'medium':
                stats['medium_severity'] = row['count']
            elif row['severity'] == 'low':
                stats['low_severity'] = row['count']
        
        return stats


# Example Usage and Testing
if __name__ == "__main__":
    print("=== Initializing Threat Detection Engine ===\n")
    engine = ThreatDetectionEngine()
    
    print("\n=== Simulating Threats ===\n")
    
    # Simulate brute force attack
    print("1. Simulating Brute Force Attack...")
    for i in range(6):
        result = engine.process_auth_event(
            username="admin",
            ip_address="192.168.1.100",
            success=False,
            failure_reason="Invalid password"
        )
        if result.get('threat_detected'):
            print(f"   Threat detected after {i+1} attempts!")
            break
    
    # Simulate SQL injection
    print("\n2. Simulating SQL Injection Attack...")
    result = engine.process_app_event(
        ip_address="10.0.0.50",
        endpoint="/api/users",
        method="POST",
        payload='{"username": "admin\' OR \'1\'=\'1"}',
        response_code=400
    )
    
    # Simulate XSS attack
    print("\n3. Simulating XSS Attack...")
    result = engine.process_app_event(
        ip_address="10.0.0.51",
        endpoint="/api/comments",
        method="POST",
        payload='{"comment": "<script>alert(\'XSS\')</script>"}',
        response_code=400
    )
    
    # Get dashboard stats
    print("\n=== Dashboard Statistics ===")
    stats = engine.get_dashboard_stats()
    print(f"Total Threats (24h): {stats['total_threats']}")
    print(f"  High Severity: {stats['high_severity']}")
    print(f"  Medium Severity: {stats['medium_severity']}")
    print(f"  Low Severity: {stats['low_severity']}")
    
    print("\nTop Attacking IPs:")
    for ip_info in stats['top_attacking_ips'][:5]:
        print(f"  {ip_info['source_ip']}: {ip_info['threat_count']} threats")
    
    print("\n=== Threat Detection Engine Ready ===")