import time
from collections import defaultdict

class BruteForceDetector:
    def __init__(self, max_attempts=5, window_seconds=300, log_file="security.log"):
        """
        :param max_attempts: Number of failed attempts allowed before flagging
        :param window_seconds: Time window (in seconds) to track attempts
        :param log_file: File to log suspicious activity
        """
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        # Track failed logins by (username, ip)
        self.failed_logins = defaultdict(list)  # {(username, ip): [timestamps]}
        self.log_file = log_file
    
    def record_failed_login(self, username: str, ip_address: str):
        """Record a failed login attempt for a given user and IP."""
        current_time = time.time()
        key = (username, ip_address)
        self.failed_logins[key].append(current_time)
        
        # Remove attempts outside the time window
        self.failed_logins[key] = [
            t for t in self.failed_logins[key]
            if current_time - t <= self.window_seconds
        ]
        
        # Check if threshold exceeded
        if len(self.failed_logins[key]) >= self.max_attempts:
            alert_msg = (f"⚠️ ALERT: Possible brute force attack detected for user '{username}' "
                         f"from IP {ip_address} at {time.ctime(current_time)}")
            print(alert_msg)
            self._log_alert(alert_msg)
            return True
        return False
    
    def reset_attempts(self, username: str, ip_address: str):
        """Reset failed attempts after successful login."""
        key = (username, ip_address)
        if key in self.failed_logins:
            self.failed_logins[key] = []
    
    def _log_alert(self, message: str):
        """Write alert message to log file."""
        with open(self.log_file, "a") as f:
            f.write(message + "\n")

# Example usage
if __name__ == "__main__":
    detector = BruteForceDetector(max_attempts=3, window_seconds=60)  # 3 fails in 1 min
    
    test_user = "alice"
    test_ip = "192.168.1.50"
    
    # Simulate failed logins
    for i in range(4):
        print(f"Failed login attempt {i+1} for {test_user} from {test_ip}")
        flagged = detector.record_failed_login(test_user, test_ip)
        if flagged:
            print("System should lock account or notify admin.")
        time.sleep(10)  # simulate time between attempts