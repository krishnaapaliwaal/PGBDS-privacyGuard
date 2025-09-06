import json
import random
import datetime

# 1. Metadata Analysis Module

def analyze_metadata(metadata_list):
    suspicious_users = {}
    user_data = {}  

    for entry in metadata_list:
        user_id = entry['user_id']
        timestamp = datetime.datetime.fromisoformat(entry['timestamp'])

        if user_id not in user_data:
            user_data[user_id] = {
                'timestamps': [],
                'contact_counts': {},
                'total_messages': 0
            }

        user_data[user_id]['timestamps'].append(timestamp)
        contact_id = entry['contact_id']
        user_data[user_id]['contact_counts'][contact_id] = user_data[user_id]['contact_counts'].get(contact_id, 0) + 1
        user_data[user_id]['total_messages'] += entry['message_count']

    for user_id, data in user_data.items():
        # Rule 1: Nighttime Activity 
        night_messages = sum(1 for ts in data['timestamps'] if 0 <= ts.hour < 5)
        if len(data['timestamps']) > 0 and night_messages / len(data['timestamps']) > 0.5:
            suspicious_users.setdefault(user_id, []).append("High nighttime activity 🌙")

        # Rule 2: High-Frequency Messaging 
        for contact_id, count in data['contact_counts'].items():
            if count > 10 and data['total_messages'] / len(data['timestamps']) > 5:
                suspicious_users.setdefault(user_id, []).append(f"Frequent messages with {contact_id} 💬")

    return suspicious_users


# 2. Slang/Codeword (Burst) Detection Module

def detect_slang_patterns(metadata_list):
    suspicious_users = {}

    for entry in metadata_list:
        user_id = entry['user_id']
        msg_count = entry['message_count']

        # Rule: Bursty messages 💥
        if msg_count > 5:
            suspicious_users.setdefault(user_id, []).append("Suspicious bursty messages 💥")

    return suspicious_users

# 3. Visual Content Analysis Module
def analyze_visuals(metadata_list):
    suspicious_users = {}

    for entry in metadata_list:
        user_id = entry['user_id']
        file_size = entry.get('file_size_kb', 0)
        file_type = entry.get('file_type', '').lower()

        # Rule: Small, repeated images 🖼
        if file_type == 'image' and 0 < file_size < 50:
            suspicious_users.setdefault(user_id, []).append("Sharing small image files 🖼")

    return suspicious_users

# 4. Honeypot Data Simulation
def simulate_honeypot_data():
    deal_data = []
    dealer_id = "dealer_42"
    buyer_id = "buyer_" + str(random.randint(100, 999))
    start_time = datetime.datetime.now() - datetime.timedelta(hours=random.randint(1, 3))

    # Dealer messages
    for i in range(15):
        entry = {
            "user_id": dealer_id,
            "contact_id": buyer_id,
            "timestamp": (start_time + datetime.timedelta(minutes=i)).isoformat(),
            "message_count": random.randint(1, 3),
            "file_size_kb": random.choice([0, 20, 45, 60]),
            "file_type": "text" if random.randint(0, 1) else "image"
        }
        deal_data.append(entry)

    # Buyer replies
    for i in range(5):
        entry = {
            "user_id": buyer_id,
            "contact_id": dealer_id,
            "timestamp": (start_time + datetime.timedelta(minutes=i + 20)).isoformat(),
            "message_count": random.randint(1, 2),
            "file_size_kb": 0,
            "file_type": "text"
        }
        deal_data.append(entry)

    with open('simulated_data.json', 'w') as f:
        json.dump(deal_data, f, indent=2)

    print("✅ Simulated honeypot data generated in 'simulated_data.json'")
    return deal_data

# 5. Risk Scoring Module (Unique Add-on)
def calculate_risk_score(all_flags):
    risk_scores = {}
    scoring_rules = {
        "High nighttime activity 🌙": 25,
        "Frequent messages": 20,
        "Suspicious bursty messages 💥": 15,
        "Sharing small image files 🖼": 20
    }

    for user_id, reasons in all_flags.items():
        score = 0
        for reason in reasons:
            for rule, points in scoring_rules.items():
                if rule in reason:
                    score += points
        risk_scores[user_id] = min(score, 100)  # Max cap at 100
    return risk_scores

# 6. Main Runner
def run_pgbds_analysis(data_file):
    try:
        with open(data_file, 'r') as f:
            metadata = json.load(f)
    except FileNotFoundError:
        print(f"❌ Error: The file '{data_file}' was not found. Run simulation first.")
        return

    print("\n🚀 Starting PrivacyGuard Basic Detection System (PGBDS++) analysis...")

    # Run detection modules
    metadata_flags = analyze_metadata(metadata)
    slang_flags = detect_slang_patterns(metadata)
    visual_flags = analyze_visuals(metadata)

    # Combine results
    all_flags = {}
    for flags in (metadata_flags, slang_flags, visual_flags):
        for user_id, reasons in flags.items():
            all_flags.setdefault(user_id, []).extend(reasons)

    # Calculate risk scores
    risk_scores = calculate_risk_score(all_flags)

    # Final Report
    if all_flags:
        print("\n--- 🚨 Suspicious Accounts Report ---")
        for user_id, reasons in all_flags.items():
            unique_reasons = set(reasons)
            print(f"\nUser ID: {user_id}")
            print(f"Risk Score: {risk_scores.get(user_id, 0)}/100")
            print("Flags:")
            for reason in unique_reasons:
                print(f"  - {reason}")
            if risk_scores[user_id] > 70:
                print("Recommendation: 🔴 High Risk - Monitor immediately!")
            elif risk_scores[user_id] > 40:
                print("Recommendation: 🟠 Medium Risk - Keep under observation.")
            else:
                print("Recommendation: 🟢 Low Risk - Seems safe.")
    else:
        print("\n🎉 No suspicious activity detected. System is clear.")

# Run Whole Pipeline
if __name__ == "__main__":
    simulate_honeypot_data()             # Step 1: Generate data
    run_pgbds_analysis('simulated_data.json')  # Step 2: Run analysis