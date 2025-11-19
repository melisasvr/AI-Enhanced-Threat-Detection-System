"""
AI-Enhanced Threat Detection System - Database Schema
Handles authentication attacks, application-level attacks, and insider threats
"""

import sqlite3
from datetime import datetime
from typing import Optional, Dict, List
import json

class ThreatDetectionDB:
    def __init__(self, db_path: str = "threat_detection.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.create_tables()
    
    def create_tables(self):
        cursor = self.conn.cursor()
        
        # Authentication Events Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS auth_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                user_agent TEXT,
                success BOOLEAN NOT NULL,
                failure_reason TEXT,
                session_id TEXT,
                geolocation TEXT,
                attempt_count INTEGER DEFAULT 1
            )
        """)
        
        # Application Events Table (API requests, inputs)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS app_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                user_id TEXT,
                ip_address TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                method TEXT NOT NULL,
                payload TEXT,
                query_params TEXT,
                headers TEXT,
                response_code INTEGER,
                response_time REAL,
                user_agent TEXT
            )
        """)
        
        # User Behavior Events Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_behavior (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                user_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                resource_accessed TEXT,
                data_volume INTEGER,
                session_duration INTEGER,
                location TEXT,
                device_type TEXT,
                unusual_time BOOLEAN DEFAULT 0
            )
        """)
        
        # Detected Threats Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                threat_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT,
                target TEXT,
                description TEXT,
                confidence_score REAL,
                model_used TEXT,
                raw_data TEXT,
                status TEXT DEFAULT 'detected',
                false_positive BOOLEAN DEFAULT 0
            )
        """)
        
        # ML Predictions Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ml_predictions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                event_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                model_name TEXT NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL,
                features TEXT,
                anomaly_score REAL
            )
        """)
        
        # Response Actions Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS response_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                threat_id INTEGER NOT NULL,
                action_type TEXT NOT NULL,
                target TEXT,
                success BOOLEAN,
                details TEXT,
                FOREIGN KEY (threat_id) REFERENCES threats(id)
            )
        """)
        
        # Blocked IPs Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                reason TEXT,
                expires_at DATETIME,
                threat_count INTEGER DEFAULT 1
            )
        """)
        
        # Threat Intelligence Cache
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS threat_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                reputation_score INTEGER,
                threat_categories TEXT,
                last_updated DATETIME DEFAULT CURRENT_TIMESTAMP,
                source TEXT
            )
        """)
        
        # Model Performance Metrics
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS model_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                model_name TEXT NOT NULL,
                metric_type TEXT NOT NULL,
                value REAL,
                details TEXT
            )
        """)
        
        # Create indexes for performance
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_auth_ip ON auth_events(ip_address)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_auth_username ON auth_events(username)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_auth_timestamp ON auth_events(timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_app_ip ON app_events(ip_address)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_app_endpoint ON app_events(endpoint)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_user_behavior_user ON user_behavior(user_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_threats_type ON threats(threat_type)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity)")
        
        self.conn.commit()
    
    # Authentication Event Methods
    def log_auth_event(self, username: str, ip_address: str, success: bool, 
                       user_agent: str = None, failure_reason: str = None,
                       session_id: str = None, geolocation: str = None):
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO auth_events 
            (username, ip_address, success, user_agent, failure_reason, session_id, geolocation)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (username, ip_address, success, user_agent, failure_reason, session_id, geolocation))
        self.conn.commit()
        return cursor.lastrowid
    
    def get_recent_auth_failures(self, username: str = None, ip_address: str = None, 
                                minutes: int = 10) -> List[Dict]:
        cursor = self.conn.cursor()
        query = """
            SELECT * FROM auth_events 
            WHERE success = 0 
            AND timestamp > datetime('now', '-{} minutes')
        """.format(minutes)
        
        params = []
        if username:
            query += " AND username = ?"
            params.append(username)
        if ip_address:
            query += " AND ip_address = ?"
            params.append(ip_address)
        
        query += " ORDER BY timestamp DESC"
        cursor.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]
    
    # Application Event Methods
    def log_app_event(self, ip_address: str, endpoint: str, method: str,
                     user_id: str = None, payload: str = None, 
                     query_params: str = None, headers: str = None,
                     response_code: int = None, response_time: float = None,
                     user_agent: str = None):
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO app_events 
            (user_id, ip_address, endpoint, method, payload, query_params, 
             headers, response_code, response_time, user_agent)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, ip_address, endpoint, method, payload, query_params, 
              headers, response_code, response_time, user_agent))
        self.conn.commit()
        return cursor.lastrowid
    
    # User Behavior Methods
    def log_user_behavior(self, user_id: str, action_type: str, 
                         resource_accessed: str = None, data_volume: int = None,
                         session_duration: int = None, location: str = None,
                         device_type: str = None, unusual_time: bool = False):
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO user_behavior 
            (user_id, action_type, resource_accessed, data_volume, 
             session_duration, location, device_type, unusual_time)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, action_type, resource_accessed, data_volume, 
              session_duration, location, device_type, unusual_time))
        self.conn.commit()
        return cursor.lastrowid
    
    def get_user_behavior_baseline(self, user_id: str, days: int = 30) -> Dict:
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT 
                COUNT(*) as total_actions,
                AVG(data_volume) as avg_data_volume,
                AVG(session_duration) as avg_session_duration,
                COUNT(DISTINCT action_type) as action_variety,
                GROUP_CONCAT(DISTINCT location) as locations
            FROM user_behavior
            WHERE user_id = ?
            AND timestamp > datetime('now', '-{} days')
        """.format(days), (user_id,))
        return dict(cursor.fetchone())
    
    # Threat Methods
    def log_threat(self, threat_type: str, severity: str, description: str,
                  source_ip: str = None, target: str = None, 
                  confidence_score: float = None, model_used: str = None,
                  raw_data: str = None):
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO threats 
            (threat_type, severity, source_ip, target, description, 
             confidence_score, model_used, raw_data)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (threat_type, severity, source_ip, target, description, 
              confidence_score, model_used, raw_data))
        self.conn.commit()
        return cursor.lastrowid
    
    # ML Prediction Methods
    def log_prediction(self, event_id: int, event_type: str, model_name: str,
                      prediction: str, confidence: float, features: Dict = None,
                      anomaly_score: float = None):
        cursor = self.conn.cursor()
        features_json = json.dumps(features) if features else None
        cursor.execute("""
            INSERT INTO ml_predictions 
            (event_id, event_type, model_name, prediction, confidence, features, anomaly_score)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (event_id, event_type, model_name, prediction, confidence, 
              features_json, anomaly_score))
        self.conn.commit()
        return cursor.lastrowid
    
    # Response Action Methods
    def log_response_action(self, threat_id: int, action_type: str, 
                           target: str = None, success: bool = True, 
                           details: str = None):
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO response_actions 
            (threat_id, action_type, target, success, details)
            VALUES (?, ?, ?, ?, ?)
        """, (threat_id, action_type, target, success, details))
        self.conn.commit()
        return cursor.lastrowid
    
    # IP Blocking Methods
    def block_ip(self, ip_address: str, reason: str, duration_minutes: int = 60):
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO blocked_ips 
            (ip_address, reason, expires_at, threat_count)
            VALUES (?, ?, datetime('now', '+{} minutes'), 
                   COALESCE((SELECT threat_count + 1 FROM blocked_ips WHERE ip_address = ?), 1))
        """.format(duration_minutes), (ip_address, reason, ip_address))
        self.conn.commit()
    
    def is_ip_blocked(self, ip_address: str) -> bool:
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT COUNT(*) as count FROM blocked_ips 
            WHERE ip_address = ? 
            AND (expires_at IS NULL OR expires_at > datetime('now'))
        """, (ip_address,))
        return cursor.fetchone()['count'] > 0
    
    # Analytics Methods
    def get_threat_statistics(self, hours: int = 24) -> Dict:
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT 
                threat_type,
                severity,
                COUNT(*) as count,
                AVG(confidence_score) as avg_confidence
            FROM threats
            WHERE timestamp > datetime('now', '-{} hours')
            GROUP BY threat_type, severity
        """.format(hours))
        return [dict(row) for row in cursor.fetchall()]
    
    def get_top_attacking_ips(self, limit: int = 10) -> List[Dict]:
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT 
                source_ip,
                COUNT(*) as threat_count,
                GROUP_CONCAT(DISTINCT threat_type) as threat_types
            FROM threats
            WHERE source_ip IS NOT NULL
            GROUP BY source_ip
            ORDER BY threat_count DESC
            LIMIT ?
        """, (limit,))
        return [dict(row) for row in cursor.fetchall()]
    
    def close(self):
        self.conn.close()


# Example Usage
if __name__ == "__main__":
    db = ThreatDetectionDB()
    
    # Log some sample events
    print("Logging sample authentication failure...")
    db.log_auth_event(
        username="admin",
        ip_address="192.168.1.100",
        success=False,
        failure_reason="Invalid password",
        user_agent="Mozilla/5.0"
    )
    
    print("Logging sample application event...")
    db.log_app_event(
        ip_address="10.0.0.50",
        endpoint="/api/users",
        method="POST",
        payload='{"username": "test\' OR 1=1--"}',
        response_code=400
    )
    
    print("Logging sample user behavior...")
    db.log_user_behavior(
        user_id="user123",
        action_type="file_download",
        resource_accessed="/sensitive/data.csv",
        data_volume=1048576,
        unusual_time=True
    )
    
    print("Logging sample threat...")
    threat_id = db.log_threat(
        threat_type="sql_injection",
        severity="high",
        source_ip="10.0.0.50",
        target="/api/users",
        description="SQL injection attempt detected",
        confidence_score=0.95,
        model_used="injection_detector_v1"
    )
    
    print(f"Threat logged with ID: {threat_id}")
    
    print("\nThreat Statistics:")
    stats = db.get_threat_statistics(hours=24)
    for stat in stats:
        print(f"  {stat['threat_type']} ({stat['severity']}): {stat['count']} threats")
    
    db.close()
    print("\nDatabase initialized successfully!")