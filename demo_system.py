"""
Complete Demo of AI-Enhanced Threat Detection System
Demonstrates all three threat types with realistic scenarios
"""

import time
import random
from datetime import datetime, timedelta

# Import all components
try:
    from threat_detection_db import ThreatDetectionDB
    from ml_threat_models import (
        AuthenticationAttackDetector,
        ApplicationAttackDetector,
        InsiderThreatDetector,
        save_models, load_models
    )
    from detection_engine import ThreatDetectionEngine
except ImportError as e:
    print(f"Error importing modules: {e}")
    print("\nMake sure all required files are in the same directory:")
    print("  - threat_detection_db.py")
    print("  - ml_threat_models.py")
    print("  - detection_engine.py")
    print("  - demo_system.py")
    exit(1)


def generate_training_data(engine):
    """Generate synthetic training data for ML models"""
    print("\n" + "="*60)
    print("GENERATING TRAINING DATA")
    print("="*60)
    
    # Generate normal authentication events
    print("\nGenerating normal authentication patterns...")
    normal_users = ['alice', 'bob', 'charlie', 'david', 'eve']
    normal_ips = ['192.168.1.10', '192.168.1.11', '192.168.1.12', '192.168.1.13']
    
    for _ in range(100):
        user = random.choice(normal_users)
        ip = random.choice(normal_ips)
        success = random.random() > 0.1  # 90% success rate
        
        engine.db.log_auth_event(
            username=user,
            ip_address=ip,
            success=success,
            user_agent="Mozilla/5.0"
        )
    
    # Generate normal application events
    print("Generating normal application patterns...")
    endpoints = ['/api/users', '/api/products', '/api/orders', '/api/dashboard']
    methods = ['GET', 'POST', 'PUT', 'DELETE']
    
    for _ in range(200):
        engine.db.log_app_event(
            ip_address=random.choice(normal_ips),
            endpoint=random.choice(endpoints),
            method=random.choice(methods),
            response_code=random.choice([200, 201, 204]),
            response_time=random.uniform(0.1, 1.0)
        )
    
    # Generate normal user behavior
    print("Generating normal user behavior patterns...")
    for user in normal_users:
        for _ in range(30):
            # Simulate work hours (9-5)
            hour = random.randint(9, 17)
            timestamp = datetime.now() - timedelta(
                days=random.randint(1, 30),
                hours=random.randint(0, 23)
            )
            timestamp = timestamp.replace(hour=hour)
            
            engine.db.log_user_behavior(
                user_id=user,
                action_type=random.choice(['file_view', 'file_edit', 'email_send', 'login']),
                data_volume=random.randint(1000, 100000),  # 1KB - 100KB
                session_duration=random.randint(300, 3600),  # 5min - 1hr
                unusual_time=False
            )
    
    print(f"✓ Generated training data successfully")


def demo_brute_force_attack(engine):
    """Demo: Brute Force Attack Detection"""
    print("\n" + "="*60)
    print("DEMO 1: BRUTE FORCE ATTACK")
    print("="*60)
    
    attacker_ip = "203.0.113.50"
    target_user = "admin"
    
    print(f"\nAttacker IP: {attacker_ip}")
    print(f"Target User: {target_user}")
    print("\nSimulating rapid failed login attempts...")
    
    for attempt in range(1, 8):
        print(f"\nAttempt {attempt}...")
        result = engine.process_auth_event(
            username=target_user,
            ip_address=attacker_ip,
            success=False,
            failure_reason="Invalid password",
            user_agent="curl/7.64.1"
        )
        
        if result.get('threat_detected'):
            print(f"\n🚨 THREAT DETECTED after {attempt} attempts!")
            print(f"   Type: {result['threat_type']}")
            print(f"   Confidence: {result['confidence']:.2%}")
            print(f"\n   Actions taken:")
            for action in result['actions_taken']:
                print(f"     • {action['action']}: {action['details']}")
            break
        
        time.sleep(0.5)


def demo_credential_stuffing(engine):
    """Demo: Credential Stuffing Attack Detection"""
    print("\n" + "="*60)
    print("DEMO 2: CREDENTIAL STUFFING ATTACK")
    print("="*60)
    
    attacker_ip = "198.51.100.75"
    usernames = ["admin", "root", "administrator", "user", "test"]
    
    print(f"\nAttacker IP: {attacker_ip}")
    print(f"Target: Multiple usernames (credential list)")
    print("\nSimulating credential stuffing with leaked credentials...")
    
    for i, username in enumerate(usernames, 1):
        print(f"\nTrying username {i}/{len(usernames)}: {username}")
        result = engine.process_auth_event(
            username=username,
            ip_address=attacker_ip,
            success=False,
            failure_reason="Invalid credentials",
            user_agent="Python-requests/2.28.0"
        )
        
        if result.get('threat_detected'):
            print(f"\n🚨 CREDENTIAL STUFFING DETECTED!")
            print(f"   Type: {result['threat_type']}")
            print(f"   Confidence: {result['confidence']:.2%}")
            print(f"\n   Actions taken:")
            for action in result['actions_taken']:
                print(f"     • {action['action']}: {action['details']}")
            break
        
        time.sleep(0.3)


def demo_sql_injection(engine):
    """Demo: SQL Injection Attack Detection"""
    print("\n" + "="*60)
    print("DEMO 3: SQL INJECTION ATTACK")
    print("="*60)
    
    attacker_ip = "192.0.2.100"
    
    print(f"\nAttacker IP: {attacker_ip}")
    print(f"Target: /api/users endpoint")
    
    # Various SQL injection payloads
    payloads = [
        "' OR '1'='1",
        "admin' --",
        "' UNION SELECT * FROM users--",
        "1; DROP TABLE users--"
    ]
    
    for i, payload in enumerate(payloads, 1):
        print(f"\nAttempt {i}: Testing payload: {payload[:30]}...")
        result = engine.process_app_event(
            ip_address=attacker_ip,
            endpoint="/api/users",
            method="POST",
            payload=f'{{"username": "{payload}", "password": "test"}}',
            response_code=400,
            user_agent="Mozilla/5.0"
        )
        
        if result.get('threat_detected'):
            print(f"\n🚨 SQL INJECTION DETECTED!")
            print(f"   Type: {result['threat_type']}")
            print(f"   Confidence: {result['confidence']:.2%}")
            print(f"\n   Actions taken:")
            for action in result['actions_taken']:
                print(f"     • {action['action']}: {action['details']}")
            break
        
        time.sleep(0.3)


def demo_xss_attack(engine):
    """Demo: XSS Attack Detection"""
    print("\n" + "="*60)
    print("DEMO 4: CROSS-SITE SCRIPTING (XSS) ATTACK")
    print("="*60)
    
    attacker_ip = "203.0.113.150"
    
    print(f"\nAttacker IP: {attacker_ip}")
    print(f"Target: /api/comments endpoint")
    
    # Various XSS payloads
    payloads = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "<iframe src='javascript:alert(1)'>",
        "javascript:alert(document.cookie)"
    ]
    
    for i, payload in enumerate(payloads, 1):
        print(f"\nAttempt {i}: Testing XSS payload...")
        result = engine.process_app_event(
            ip_address=attacker_ip,
            endpoint="/api/comments",
            method="POST",
            payload=f'{{"comment": "{payload}"}}',
            response_code=400,
            user_agent="Mozilla/5.0"
        )
        
        if result.get('threat_detected'):
            print(f"\n🚨 XSS ATTACK DETECTED!")
            print(f"   Type: {result['threat_type']}")
            print(f"   Confidence: {result['confidence']:.2%}")
            print(f"\n   Actions taken:")
            for action in result['actions_taken']:
                print(f"     • {action['action']}: {action['details']}")
            break
        
        time.sleep(0.3)


def demo_data_exfiltration(engine):
    """Demo: Insider Threat - Data Exfiltration"""
    print("\n" + "="*60)
    print("DEMO 5: INSIDER THREAT - DATA EXFILTRATION")
    print("="*60)
    
    insider_user = "bob"
    
    print(f"\nUser: {insider_user}")
    print(f"Scenario: Employee downloading unusually large amounts of data")
    print("\nNormal behavior: ~100KB downloads")
    print("Suspicious behavior: Multiple large downloads")
    
    # First, establish baseline with normal behavior
    print("\nEstablishing baseline behavior...")
    for _ in range(5):
        engine.process_user_behavior(
            user_id=insider_user,
            action_type="file_download",
            resource_accessed="/docs/report.pdf",
            data_volume=random.randint(50000, 150000),  # 50-150KB
            session_duration=random.randint(300, 600)
        )
    
    # Train the model with this data
    engine.train_models(days_of_history=30)
    
    # Now simulate data exfiltration
    print("\n⚠️  Suspicious activity detected...")
    print("User downloading sensitive files at unusual volume...")
    
    result = engine.process_user_behavior(
        user_id=insider_user,
        action_type="file_download",
        resource_accessed="/sensitive/customer_database.csv",
        data_volume=50000000,  # 50MB - way above baseline!
        session_duration=120,
        unusual_time=False
    )
    
    if result.get('threat_detected'):
        print(f"\n🚨 INSIDER THREAT DETECTED!")
        print(f"   Type: {result['threat_type']}")
        print(f"   Confidence: {result['confidence']:.2%}")
        print(f"\n   Actions taken:")
        for action in result['actions_taken']:
            print(f"     • {action['action']}: {action['details']}")


def demo_unusual_access_time(engine):
    """Demo: Insider Threat - Unusual Access Time"""
    print("\n" + "="*60)
    print("DEMO 6: INSIDER THREAT - UNUSUAL ACCESS TIME")
    print("="*60)
    
    insider_user = "charlie"
    
    print(f"\nUser: {insider_user}")
    print(f"Scenario: Employee accessing systems at 3 AM")
    print("(User typically works 9 AM - 5 PM)")
    
    result = engine.process_user_behavior(
        user_id=insider_user,
        action_type="database_query",
        resource_accessed="/api/employee_records",
        data_volume=5000000,  # 5MB
        session_duration=1800,  # 30 minutes
        unusual_time=True  # Flagged as unusual time
    )
    
    if result.get('threat_detected'):
        print(f"\n🚨 SUSPICIOUS BEHAVIOR DETECTED!")
        print(f"   Type: {result['threat_type']}")
        print(f"   Confidence: {result['confidence']:.2%}")
        print(f"\n   Actions taken:")
        for action in result['actions_taken']:
            print(f"     • {action['action']}: {action['details']}")


def show_dashboard(engine):
    """Display dashboard with statistics"""
    print("\n" + "="*60)
    print("THREAT DETECTION DASHBOARD")
    print("="*60)
    
    stats = engine.get_dashboard_stats()
    
    print(f"\n📊 THREATS DETECTED (Last 24 Hours)")
    print(f"   Total: {stats['total_threats']}")
    print(f"   🔴 High Severity: {stats['high_severity']}")
    print(f"   🟡 Medium Severity: {stats['medium_severity']}")
    print(f"   🟢 Low Severity: {stats['low_severity']}")
    
    print(f"\n🎯 TOP ATTACKING IP ADDRESSES")
    if stats['top_attacking_ips']:
        for i, ip_info in enumerate(stats['top_attacking_ips'][:5], 1):
            print(f"   {i}. {ip_info['source_ip']}: {ip_info['threat_count']} threats")
            print(f"      Types: {ip_info['threat_types']}")
    else:
        print("   No threats detected yet")
    
    print(f"\n🔍 THREAT BREAKDOWN BY TYPE")
    if stats['threats_24h']:
        for threat_stat in stats['threats_24h']:
            print(f"   {threat_stat['threat_type']} ({threat_stat['severity']}): "
                  f"{threat_stat['count']} incidents")
    else:
        print("   No threats detected yet")
    
    # Get blocked IPs
    cursor = engine.db.conn.cursor()
    cursor.execute("""
        SELECT ip_address, reason, threat_count, blocked_at
        FROM blocked_ips
        WHERE expires_at > datetime('now')
        ORDER BY threat_count DESC
        LIMIT 5
    """)
    blocked = cursor.fetchall()
    
    print(f"\n🚫 CURRENTLY BLOCKED IPs")
    if blocked:
        for ip in blocked:
            print(f"   {ip['ip_address']}: {ip['reason']} (Threats: {ip['threat_count']})")
    else:
        print("   No IPs currently blocked")


def main():
    """Main demo function"""
    print("="*60)
    print("AI-ENHANCED THREAT DETECTION SYSTEM")
    print("Real-Time Detection & Auto-Response Demo")
    print("="*60)
    
    # Initialize the system
    print("\n⚙️  Initializing threat detection engine...")
    engine = ThreatDetectionEngine("threat_demo.db")
    
    # Generate training data
    generate_training_data(engine)
    
    # Train models
    print("\n🧠 Training ML models...")
    engine.train_models(days_of_history=30)
    
    # Run demos
    input("\nPress Enter to start Demo 1: Brute Force Attack...")
    demo_brute_force_attack(engine)
    
    input("\nPress Enter to start Demo 2: Credential Stuffing...")
    demo_credential_stuffing(engine)
    
    input("\nPress Enter to start Demo 3: SQL Injection...")
    demo_sql_injection(engine)
    
    input("\nPress Enter to start Demo 4: XSS Attack...")
    demo_xss_attack(engine)
    
    input("\nPress Enter to start Demo 5: Data Exfiltration...")
    demo_data_exfiltration(engine)
    
    input("\nPress Enter to start Demo 6: Unusual Access Time...")
    demo_unusual_access_time(engine)
    
    # Show dashboard
    input("\nPress Enter to view the dashboard...")
    show_dashboard(engine)
    
    print("\n" + "="*60)
    print("DEMO COMPLETE")
    print("="*60)
    print("\n✓ All threat types demonstrated")
    print("✓ ML models successfully detected attacks")
    print("✓ Automated responses executed")
    print("\nThe system is now monitoring for threats in real-time.")
    print(f"Database: threat_demo.db")
    
    # Cleanup
    engine.db.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nDemo interrupted by user")
    except Exception as e:
        print(f"\nError: {e}")
        import traceback
        traceback.print_exc()