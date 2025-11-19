"""
AI-Enhanced Threat Detection System - Machine Learning Models
Includes models for authentication attacks, application attacks, and insider threats
"""

import numpy as np
import re
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from collections import Counter
from datetime import datetime, timedelta
import pickle
import os

class AuthenticationAttackDetector:
    """Detects brute force and credential stuffing attacks"""
    
    def __init__(self):
        self.model = IsolationForest(contamination=0.1, random_state=42)
        self.scaler = StandardScaler()
        self.trained = False
        
        # Thresholds
        self.FAILED_LOGIN_THRESHOLD = 5
        self.TIME_WINDOW_MINUTES = 10
        self.CREDENTIAL_STUFFING_THRESHOLD = 3
    
    def extract_features(self, auth_events):
        """Extract features from authentication events"""
        features = []
        
        for event in auth_events:
            # Time-based features
            hour = datetime.fromisoformat(event['timestamp']).hour
            is_business_hours = 1 if 9 <= hour <= 17 else 0
            
            # Calculate failure rate for this IP
            ip_events = [e for e in auth_events if e['ip_address'] == event['ip_address']]
            failure_rate = sum(1 for e in ip_events if not e['success']) / len(ip_events) if ip_events else 0
            
            # Calculate unique usernames from this IP
            unique_usernames = len(set(e['username'] for e in ip_events))
            
            # Time since last attempt from this IP
            ip_timestamps = [datetime.fromisoformat(e['timestamp']) for e in ip_events]
            ip_timestamps.sort()
            if len(ip_timestamps) > 1:
                time_diff = (ip_timestamps[-1] - ip_timestamps[-2]).total_seconds()
            else:
                time_diff = 3600  # Default 1 hour if first attempt
            
            features.append([
                failure_rate,
                unique_usernames,
                time_diff,
                is_business_hours,
                hour,
                len(ip_events)  # Total attempts from IP
            ])
        
        return np.array(features)
    
    def train(self, auth_events):
        """Train the model on historical authentication events"""
        if len(auth_events) < 10:
            print("Not enough data to train authentication model")
            return
        
        features = self.extract_features(auth_events)
        features_scaled = self.scaler.fit_transform(features)
        self.model.fit(features_scaled)
        self.trained = True
        print(f"Authentication model trained on {len(auth_events)} events")
    
    def detect_brute_force(self, recent_events, ip_address):
        """Detect brute force attack from specific IP"""
        ip_failures = [e for e in recent_events 
                      if e['ip_address'] == ip_address and not e['success']]
        
        if len(ip_failures) >= self.FAILED_LOGIN_THRESHOLD:
            return {
                'detected': True,
                'confidence': min(len(ip_failures) / (self.FAILED_LOGIN_THRESHOLD * 2), 1.0),
                'threat_type': 'brute_force',
                'details': f'{len(ip_failures)} failed login attempts in {self.TIME_WINDOW_MINUTES} minutes'
            }
        return {'detected': False}
    
    def detect_credential_stuffing(self, recent_events, ip_address):
        """Detect credential stuffing (multiple usernames from same IP)"""
        ip_events = [e for e in recent_events if e['ip_address'] == ip_address]
        unique_users = len(set(e['username'] for e in ip_events))
        
        if unique_users >= self.CREDENTIAL_STUFFING_THRESHOLD and len(ip_events) > unique_users:
            failure_rate = sum(1 for e in ip_events if not e['success']) / len(ip_events)
            return {
                'detected': True,
                'confidence': min(failure_rate * unique_users / 10, 1.0),
                'threat_type': 'credential_stuffing',
                'details': f'{unique_users} different usernames attempted from same IP'
            }
        return {'detected': False}
    
    def predict(self, event, recent_events):
        """Predict if event is part of an attack"""
        # Rule-based detection
        brute_force = self.detect_brute_force(recent_events, event['ip_address'])
        if brute_force['detected']:
            return brute_force
        
        credential_stuffing = self.detect_credential_stuffing(recent_events, event['ip_address'])
        if credential_stuffing['detected']:
            return credential_stuffing
        
        # ML-based anomaly detection
        if self.trained and len(recent_events) > 0:
            features = self.extract_features([event] + recent_events)
            features_scaled = self.scaler.transform(features[:1])
            anomaly_score = self.model.score_samples(features_scaled)[0]
            
            if anomaly_score < -0.5:  # Threshold for anomaly
                return {
                    'detected': True,
                    'confidence': min(abs(anomaly_score), 1.0),
                    'threat_type': 'anomalous_authentication',
                    'details': f'Unusual authentication pattern detected (anomaly score: {anomaly_score:.3f})'
                }
        
        return {'detected': False}


class ApplicationAttackDetector:
    """Detects SQL injection, XSS, and other application-level attacks"""
    
    def __init__(self):
        # SQL Injection patterns
        self.sql_patterns = [
            r"(\bunion\b.*\bselect\b)",
            r"(\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)",
            r"(;.*drop\s+table)",
            r"(--\s*$)",
            r"('.*or.*'.*=.*')",
            r"(\bexec\b.*\()",
            r"(\bexecute\b.*\()",
        ]
        
        # XSS patterns
        self.xss_patterns = [
            r"<script[^>]*>.*?</script>",
            r"javascript:",
            r"onerror\s*=",
            r"onload\s*=",
            r"<iframe",
            r"<object",
            r"<embed",
        ]
        
        # Path traversal
        self.traversal_patterns = [
            r"\.\./",
            r"\.\.\\",
            r"%2e%2e/",
            r"%252e%252e/",
        ]
        
        # Command injection
        self.command_patterns = [
            r";\s*(cat|ls|pwd|whoami|wget|curl)",
            r"\|\s*(cat|ls|pwd|whoami)",
            r"`.*`",
            r"\$\(.*\)",
        ]
    
    def check_sql_injection(self, payload):
        """Check for SQL injection patterns"""
        if not payload:
            return {'detected': False}
        
        payload_lower = payload.lower()
        matches = []
        
        for pattern in self.sql_patterns:
            if re.search(pattern, payload_lower, re.IGNORECASE):
                matches.append(pattern)
        
        if matches:
            return {
                'detected': True,
                'confidence': min(len(matches) / 3, 1.0),
                'threat_type': 'sql_injection',
                'details': f'SQL injection pattern detected: {len(matches)} patterns matched'
            }
        return {'detected': False}
    
    def check_xss(self, payload):
        """Check for XSS patterns"""
        if not payload:
            return {'detected': False}
        
        matches = []
        for pattern in self.xss_patterns:
            if re.search(pattern, payload, re.IGNORECASE):
                matches.append(pattern)
        
        if matches:
            return {
                'detected': True,
                'confidence': min(len(matches) / 2, 1.0),
                'threat_type': 'xss',
                'details': f'XSS pattern detected: {len(matches)} patterns matched'
            }
        return {'detected': False}
    
    def check_path_traversal(self, payload):
        """Check for path traversal attacks"""
        if not payload:
            return {'detected': False}
        
        for pattern in self.traversal_patterns:
            if re.search(pattern, payload, re.IGNORECASE):
                return {
                    'detected': True,
                    'confidence': 0.9,
                    'threat_type': 'path_traversal',
                    'details': 'Path traversal pattern detected'
                }
        return {'detected': False}
    
    def check_command_injection(self, payload):
        """Check for command injection"""
        if not payload:
            return {'detected': False}
        
        for pattern in self.command_patterns:
            if re.search(pattern, payload, re.IGNORECASE):
                return {
                    'detected': True,
                    'confidence': 0.95,
                    'threat_type': 'command_injection',
                    'details': 'Command injection pattern detected'
                }
        return {'detected': False}
    
    def check_rate_limit_abuse(self, recent_events, ip_address, threshold=100):
        """Detect potential DoS or API abuse"""
        ip_events = [e for e in recent_events if e['ip_address'] == ip_address]
        
        if len(ip_events) > threshold:
            return {
                'detected': True,
                'confidence': min(len(ip_events) / (threshold * 2), 1.0),
                'threat_type': 'rate_limit_abuse',
                'details': f'{len(ip_events)} requests in short time window'
            }
        return {'detected': False}
    
    def predict(self, event, recent_events):
        """Analyze application event for attacks"""
        payload = event.get('payload', '') or ''
        query_params = event.get('query_params', '') or ''
        combined_input = f"{payload} {query_params}"
        
        # Check for SQL injection
        sql_result = self.check_sql_injection(combined_input)
        if sql_result['detected']:
            return sql_result
        
        # Check for XSS
        xss_result = self.check_xss(combined_input)
        if xss_result['detected']:
            return xss_result
        
        # Check for path traversal
        traversal_result = self.check_path_traversal(combined_input)
        if traversal_result['detected']:
            return traversal_result
        
        # Check for command injection
        cmd_result = self.check_command_injection(combined_input)
        if cmd_result['detected']:
            return cmd_result
        
        # Check rate limiting
        rate_result = self.check_rate_limit_abuse(recent_events, event['ip_address'])
        if rate_result['detected']:
            return rate_result
        
        return {'detected': False}


class InsiderThreatDetector:
    """Detects anomalous user behavior indicating insider threats"""
    
    def __init__(self):
        self.model = IsolationForest(contamination=0.05, random_state=42)
        self.scaler = StandardScaler()
        self.user_baselines = {}
        self.trained = False
    
    def calculate_baseline(self, user_behaviors):
        """Calculate baseline behavior for each user"""
        user_data = {}
        
        for behavior in user_behaviors:
            user_id = behavior['user_id']
            if user_id not in user_data:
                user_data[user_id] = []
            user_data[user_id].append(behavior)
        
        baselines = {}
        for user_id, behaviors in user_data.items():
            baselines[user_id] = {
                'avg_data_volume': np.mean([b.get('data_volume', 0) or 0 for b in behaviors]),
                'avg_session_duration': np.mean([b.get('session_duration', 0) or 0 for b in behaviors]),
                'common_actions': Counter([b['action_type'] for b in behaviors]).most_common(5),
                'common_resources': set([b.get('resource_accessed', '') for b in behaviors if b.get('resource_accessed')]),
                'typical_hours': [datetime.fromisoformat(b['timestamp']).hour for b in behaviors]
            }
        
        return baselines
    
    def extract_features(self, behavior, baseline):
        """Extract features for insider threat detection"""
        hour = datetime.fromisoformat(behavior['timestamp']).hour
        
        # Compare to baseline
        data_volume = behavior.get('data_volume', 0) or 0
        volume_deviation = 0
        if baseline['avg_data_volume'] > 0:
            volume_deviation = abs(data_volume - baseline['avg_data_volume']) / baseline['avg_data_volume']
        
        session_duration = behavior.get('session_duration', 0) or 0
        duration_deviation = 0
        if baseline['avg_session_duration'] > 0:
            duration_deviation = abs(session_duration - baseline['avg_session_duration']) / baseline['avg_session_duration']
        
        # Check if action type is uncommon
        common_action_types = [action for action, _ in baseline['common_actions']]
        is_uncommon_action = 0 if behavior['action_type'] in common_action_types else 1
        
        # Check if accessing unusual resource
        is_unusual_resource = 0
        if behavior.get('resource_accessed') and behavior['resource_accessed'] not in baseline['common_resources']:
            is_unusual_resource = 1
        
        # Check if unusual time
        is_unusual_time = 1 if behavior.get('unusual_time') else 0
        
        # Check if hour is typical
        hour_frequency = baseline['typical_hours'].count(hour) / len(baseline['typical_hours'])
        
        features = [
            volume_deviation,
            duration_deviation,
            is_uncommon_action,
            is_unusual_resource,
            is_unusual_time,
            1 - hour_frequency,  # Higher score for unusual hours
            data_volume / 1000000,  # Normalize to MB
            session_duration / 3600  # Normalize to hours
        ]
        
        return np.array(features).reshape(1, -1)
    
    def train(self, user_behaviors):
        """Train the insider threat detection model"""
        if len(user_behaviors) < 20:
            print("Not enough data to train insider threat model")
            return
        
        self.user_baselines = self.calculate_baseline(user_behaviors)
        
        all_features = []
        for behavior in user_behaviors:
            user_id = behavior['user_id']
            if user_id in self.user_baselines:
                features = self.extract_features(behavior, self.user_baselines[user_id])
                all_features.append(features.flatten())
        
        if len(all_features) > 0:
            features_array = np.array(all_features)
            features_scaled = self.scaler.fit_transform(features_array)
            self.model.fit(features_scaled)
            self.trained = True
            print(f"Insider threat model trained on {len(user_behaviors)} behaviors")
    
    def predict(self, behavior):
        """Predict if behavior is anomalous"""
        user_id = behavior['user_id']
        
        # If no baseline for user, flag as potential threat
        if user_id not in self.user_baselines:
            return {
                'detected': True,
                'confidence': 0.6,
                'threat_type': 'unknown_user_behavior',
                'details': 'No baseline established for this user'
            }
        
        baseline = self.user_baselines[user_id]
        
        # Rule-based checks
        data_volume = behavior.get('data_volume', 0) or 0
        if data_volume > baseline['avg_data_volume'] * 5:
            return {
                'detected': True,
                'confidence': 0.8,
                'threat_type': 'data_exfiltration',
                'details': f'Data volume {data_volume/1000000:.1f}MB exceeds baseline by 5x'
            }
        
        if behavior.get('unusual_time'):
            return {
                'detected': True,
                'confidence': 0.7,
                'threat_type': 'unusual_access_time',
                'details': 'Access during unusual hours'
            }
        
        # ML-based detection
        if self.trained:
            features = self.extract_features(behavior, baseline)
            features_scaled = self.scaler.transform(features)
            anomaly_score = self.model.score_samples(features_scaled)[0]
            
            if anomaly_score < -0.3:
                return {
                    'detected': True,
                    'confidence': min(abs(anomaly_score), 1.0),
                    'threat_type': 'anomalous_user_behavior',
                    'details': f'Unusual behavior pattern detected (score: {anomaly_score:.3f})'
                }
        
        return {'detected': False}


# Model persistence
def save_models(auth_model, app_model, insider_model, path="models"):
    """Save trained models to disk"""
    os.makedirs(path, exist_ok=True)
    
    with open(f"{path}/auth_model.pkl", 'wb') as f:
        pickle.dump(auth_model, f)
    with open(f"{path}/app_model.pkl", 'wb') as f:
        pickle.dump(app_model, f)
    with open(f"{path}/insider_model.pkl", 'wb') as f:
        pickle.dump(insider_model, f)
    
    print(f"Models saved to {path}/")


def load_models(path="models"):
    """Load trained models from disk"""
    with open(f"{path}/auth_model.pkl", 'rb') as f:
        auth_model = pickle.load(f)
    with open(f"{path}/app_model.pkl", 'rb') as f:
        app_model = pickle.load(f)
    with open(f"{path}/insider_model.pkl", 'rb') as f:
        insider_model = pickle.load(f)
    
    print(f"Models loaded from {path}/")
    return auth_model, app_model, insider_model


# Example Usage
if __name__ == "__main__":
    print("=== Authentication Attack Detector ===")
    auth_detector = AuthenticationAttackDetector()
    
    # Simulate authentication events
    sample_auth_events = [
        {'timestamp': datetime.now().isoformat(), 'username': 'admin', 'ip_address': '192.168.1.100', 'success': False},
        {'timestamp': datetime.now().isoformat(), 'username': 'admin', 'ip_address': '192.168.1.100', 'success': False},
        {'timestamp': datetime.now().isoformat(), 'username': 'admin', 'ip_address': '192.168.1.100', 'success': False},
        {'timestamp': datetime.now().isoformat(), 'username': 'admin', 'ip_address': '192.168.1.100', 'success': False},
        {'timestamp': datetime.now().isoformat(), 'username': 'admin', 'ip_address': '192.168.1.100', 'success': False},
        {'timestamp': datetime.now().isoformat(), 'username': 'admin', 'ip_address': '192.168.1.100', 'success': False},
    ]
    
    result = auth_detector.predict(sample_auth_events[-1], sample_auth_events)
    print(f"Brute force detection: {result}")
    
    print("\n=== Application Attack Detector ===")
    app_detector = ApplicationAttackDetector()
    
    # Test SQL injection
    sql_event = {
        'payload': "username=admin' OR '1'='1",
        'ip_address': '10.0.0.50'
    }
    result = app_detector.predict(sql_event, [])
    print(f"SQL Injection test: {result}")
    
    # Test XSS
    xss_event = {
        'payload': "<script>alert('XSS')</script>",
        'ip_address': '10.0.0.51'
    }
    result = app_detector.predict(xss_event, [])
    print(f"XSS test: {result}")
    
    print("\n=== Insider Threat Detector ===")
    insider_detector = InsiderThreatDetector()
    
    # This would normally be trained on historical data
    print("Insider threat detector initialized (requires training data)")
    
    print("\nAll models initialized successfully!")