import hashlib
import bcrypt
import pyotp
import qrcode
import time
import secrets
import string
from datetime import datetime

# ============================================================================
# SECTION 1: Password Strength Analysis
# ============================================================================

def analyze_password_strength(password):
    """
    Analyze password strength based on common criteria.
    Returns a score and feedback.
    """
    score = 0
    feedback = []
    
    # Length check
    if len(password) >= 8:
        score += 1
    else:
        feedback.append("❌ Password should be at least 8 characters")
    
    if len(password) >= 12:
        score += 1
    else:
        feedback.append("⚠️  Consider using 12+ characters")
    
    # Character variety
    if any(c.isupper() for c in password):
        score += 1
    else:
        feedback.append("❌ Add uppercase letters")
    
    if any(c.islower() for c in password):
        score += 1
    else:
        feedback.append("❌ Add lowercase letters")
    
    if any(c.isdigit() for c in password):
        score += 1
    else:
        feedback.append("❌ Add numbers")
    
    if any(c in string.punctuation for c in password):
        score += 1
    else:
        feedback.append("❌ Add special characters")
    
    # Common patterns
    common_passwords = ['password', '123456', 'qwerty', 'admin', 'letmein']
    if password.lower() in common_passwords:
        score = 0
        feedback.append("🚨 CRITICAL: Using a common password!")
    
    # Strength rating
    if score >= 5:
        strength = "Strong 💪"
    elif score >= 3:
        strength = "Moderate ⚠️"
    else:
        strength = "Weak 🔴"
    
    return {
        'score': score,
        'max_score': 6,
        'strength': strength,
        'feedback': feedback
    }


def demo_password_analysis():
    """Demonstrate password strength analysis"""
    print("\n" + "="*60)
    print("SECTION 1: Password Strength Analysis")
    print("="*60)
    
    test_passwords = [
        "password",
        "Pass123",
        "MyP@ssw0rd",
        "C0mpl3x!P@ssw0rd#2024"
    ]
    
    for pwd in test_passwords:
        print(f"\n🔍 Testing: '{pwd}'")
        result = analyze_password_strength(pwd)
        print(f"   Strength: {result['strength']} ({result['score']}/{result['max_score']})")
        if result['feedback']:
            print("   Feedback:")
            for fb in result['feedback']:
                print(f"      {fb}")


# ============================================================================
# SECTION 2: Password Hashing (Insecure vs Secure)
# ============================================================================

def hash_with_md5(password):
    """Hash password with MD5 (INSECURE - for demonstration only)"""
    return hashlib.md5(password.encode()).hexdigest()


def hash_with_sha256(password):
    """Hash password with SHA256 (better but still vulnerable)"""
    return hashlib.sha256(password.encode()).hexdigest()


def hash_with_bcrypt(password, rounds=12):
    """Hash password with bcrypt (SECURE)"""
    salt = bcrypt.gensalt(rounds=rounds)
    return bcrypt.hashpw(password.encode(), salt)


def verify_bcrypt(password, hashed):
    """Verify bcrypt hashed password"""
    return bcrypt.checkpw(password.encode(), hashed)


def demo_hashing():
    """Demonstrate different hashing methods"""
    print("\n" + "="*60)
    print("SECTION 2: Password Hashing Methods")
    print("="*60)
    
    password = "MySecurePassword123!"
    
    print(f"\n📝 Original Password: {password}")
    print("\n1️⃣  MD5 Hash (INSECURE):")
    md5_hash = hash_with_md5(password)
    print(f"   {md5_hash}")
    print("   ⚠️  Vulnerable to rainbow tables!")
    
    print("\n2️⃣  SHA256 Hash:")
    sha_hash = hash_with_sha256(password)
    print(f"   {sha_hash}")
    print("   ⚠️  Fast hash = easier to crack!")
    
    print("\n3️⃣  bcrypt Hash (SECURE):")
    bcrypt_hash = hash_with_bcrypt(password)
    print(f"   {bcrypt_hash.decode()}")
    print("   ✅ Slow hash with salt = much harder to crack!")
    
    # Verify bcrypt
    print("\n🔐 Verifying bcrypt password:")
    print(f"   Correct password: {verify_bcrypt(password, bcrypt_hash)}")
    print(f"   Wrong password: {verify_bcrypt('WrongPassword', bcrypt_hash)}")


# ============================================================================
# SECTION 3: Salt and Pepper Implementation
# ============================================================================

def generate_salt(length=16):
    """Generate a random salt"""
    return secrets.token_hex(length)


def hash_with_salt(password, salt=None):
    """Hash password with salt"""
    if salt is None:
        salt = generate_salt()
    
    salted = salt + password
    hashed = hashlib.sha256(salted.encode()).hexdigest()
    
    return {
        'salt': salt,
        'hash': hashed
    }


def hash_with_pepper(password, salt, pepper):
    """Hash password with both salt and pepper"""
    combined = salt + password + pepper
    return hashlib.sha256(combined.encode()).hexdigest()


def demo_salt_pepper():
    """Demonstrate salt and pepper usage"""
    print("\n" + "="*60)
    print("SECTION 3: Salt and Pepper Implementation")
    print("="*60)
    
    password = "user123password"
    
    # Without salt (same password = same hash)
    print("\n❌ WITHOUT SALT:")
    hash1 = hashlib.sha256(password.encode()).hexdigest()
    hash2 = hashlib.sha256(password.encode()).hexdigest()
    print(f"   User 1 hash: {hash1}")
    print(f"   User 2 hash: {hash2}")
    print(f"   Same hash? {hash1 == hash2} ⚠️ Rainbow table attack!")
    
    # With salt (different salts = different hashes)
    print("\n✅ WITH SALT:")
    result1 = hash_with_salt(password)
    result2 = hash_with_salt(password)
    print(f"   User 1 salt: {result1['salt']}")
    print(f"   User 1 hash: {result1['hash']}")
    print(f"   User 2 salt: {result2['salt']}")
    print(f"   User 2 hash: {result2['hash']}")
    print(f"   Same hash? {result1['hash'] == result2['hash']} ✅ Rainbow table defeated!")
    
    # With pepper (additional secret)
    print("\n🌶️  WITH SALT AND PEPPER:")
    pepper = "SECRET_PEPPER_VALUE_NOT_IN_DB"  # Stored separately, not in database
    salt = generate_salt()
    peppered_hash = hash_with_pepper(password, salt, pepper)
    print(f"   Salt (in DB): {salt}")
    print(f"   Pepper (secret): {pepper}")
    print(f"   Final hash: {peppered_hash}")
    print("   ✅ Even if DB is compromised, attacker doesn't have pepper!")


# ============================================================================
# SECTION 4: TOTP (Time-based One-Time Password) Implementation
# ============================================================================

class TOTPAuthenticator:
    """Implement TOTP-based 2FA"""
    
    def __init__(self, account_name, issuer_name="SecureApp"):
        self.account_name = account_name
        self.issuer_name = issuer_name
        self.secret = pyotp.random_base32()
        self.totp = pyotp.TOTP(self.secret)
    
    def get_provisioning_uri(self):
        """Get URI for QR code generation"""
        return self.totp.provisioning_uri(
            name=self.account_name,
            issuer_name=self.issuer_name
        )
    
    def generate_qr_code(self, filename="totp_qr.png"):
        """Generate QR code for authenticator app"""
        uri = self.get_provisioning_uri()
        qr = qrcode.QRCode(version=1, box_size=10, border=5)
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        img.save(filename)
        return filename
    
    def get_current_code(self):
        """Get current TOTP code"""
        return self.totp.now()
    
    def verify_code(self, code):
        """Verify TOTP code (allows 30 second window)"""
        return self.totp.verify(code, valid_window=1)
    
    def get_time_remaining(self):
        """Get seconds remaining for current code"""
        return 30 - (int(time.time()) % 30)


def demo_totp():
    """Demonstrate TOTP 2FA"""
    print("\n" + "="*60)
    print("SECTION 4: TOTP (2FA) Implementation")
    print("="*60)
    
    # Create authenticator
    auth = TOTPAuthenticator("user@example.com")
    
    print("\n🔑 Setting up TOTP:")
    print(f"   Secret Key: {auth.secret}")
    print(f"   Account: {auth.account_name}")
    
    # Generate QR code
    print("\n📱 QR Code generated: totp_qr.png")
    print("   (Scan with Google Authenticator or similar app)")
    try:
        auth.generate_qr_code()
        print("   ✅ QR code saved successfully!")
    except Exception as e:
        print(f"   ⚠️  Could not save QR code: {e}")
    
    # Show current codes
    print("\n🔢 Current TOTP codes:")
    for i in range(3):
        code = auth.get_current_code()
        remaining = auth.get_time_remaining()
        print(f"   Code: {code} (valid for {remaining} seconds)")
        time.sleep(1)
    
    # Verify code
    print("\n✅ Verification test:")
    current_code = auth.get_current_code()
    print(f"   Testing code: {current_code}")
    print(f"   Valid: {auth.verify_code(current_code)}")
    print(f"   Invalid code test: {auth.verify_code('000000')}")


# ============================================================================
# SECTION 5: Brute Force Attack Simulation
# ============================================================================

def simulate_brute_force(target_hash, hash_type='md5', max_attempts=10000):
    """
    Simulate a brute force attack on a password hash.
    WARNING: Educational purposes only!
    """
    print("\n⚠️  Simulating brute force attack (educational only)...")
    
    # Common password list (tiny subset)
    common_passwords = [
        'password', '123456', '12345678', 'qwerty', 'abc123',
        'monkey', '1234567', 'letmein', 'trustno1', 'dragon',
        'baseball', 'iloveyou', 'master', 'sunshine', 'ashley',
        'bailey', 'passw0rd', 'shadow', '123123', '654321'
    ]
    
    start_time = time.time()
    attempts = 0
    
    for password in common_passwords:
        attempts += 1
        if attempts > max_attempts:
            break
        
        # Hash the candidate password
        if hash_type == 'md5':
            candidate_hash = hash_with_md5(password)
        elif hash_type == 'sha256':
            candidate_hash = hash_with_sha256(password)
        else:
            continue
        
        # Check if it matches
        if candidate_hash == target_hash:
            elapsed = time.time() - start_time
            return {
                'success': True,
                'password': password,
                'attempts': attempts,
                'time': elapsed
            }
    
    elapsed = time.time() - start_time
    return {
        'success': False,
        'attempts': attempts,
        'time': elapsed
    }


def demo_brute_force():
    """Demonstrate brute force attack"""
    print("\n" + "="*60)
    print("SECTION 5: Brute Force Attack Simulation")
    print("="*60)
    
    weak_password = "password"
    
    print(f"\n🎯 Target: Hash of '{weak_password}'")
    
    # MD5 brute force
    print("\n1️⃣  Attacking MD5 hash:")
    md5_hash = hash_with_md5(weak_password)
    print(f"   Hash: {md5_hash}")
    result = simulate_brute_force(md5_hash, 'md5')
    if result['success']:
        print(f"   ✅ CRACKED in {result['time']:.4f} seconds!")
        print(f"   Password: {result['password']}")
        print(f"   Attempts: {result['attempts']}")
    
    # SHA256 brute force
    print("\n2️⃣  Attacking SHA256 hash:")
    sha_hash = hash_with_sha256(weak_password)
    print(f"   Hash: {sha_hash}")
    result = simulate_brute_force(sha_hash, 'sha256')
    if result['success']:
        print(f"   ✅ CRACKED in {result['time']:.4f} seconds!")
        print(f"   Password: {result['password']}")
        print(f"   Attempts: {result['attempts']}")
    
    # bcrypt is much harder
    print("\n3️⃣  bcrypt with salt:")
    bcrypt_hash = hash_with_bcrypt(weak_password)
    print(f"   Hash: {bcrypt_hash.decode()}")
    print("   ⏱️  bcrypt is intentionally SLOW - would take hours/days!")
    print("   This is why bcrypt is recommended for passwords.")


# ============================================================================
# SECTION 6: Complete Authentication System Demo
# ============================================================================

class SecureAuthSystem:
    """A simple secure authentication system"""
    
    def __init__(self):
        self.users = {}
        self.pepper = "SYSTEM_PEPPER_SECRET"
    
    def register_user(self, username, password):
        """Register a new user with secure password storage"""
        if username in self.users:
            return {'success': False, 'message': 'User already exists'}
        
        # Analyze password strength
        strength = analyze_password_strength(password)
        if strength['score'] < 3:
            return {
                'success': False,
                'message': 'Password too weak',
                'feedback': strength['feedback']
            }
        
        # Generate salt and hash password
        salt = generate_salt()
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        
        # Setup TOTP
        totp_auth = TOTPAuthenticator(username)
        
        # Store user data
        self.users[username] = {
            'password_hash': password_hash,
            'salt': salt,
            'totp_secret': totp_auth.secret,
            'created_at': datetime.now()
        }
        
        return {
            'success': True,
            'message': 'User registered successfully',
            'totp_secret': totp_auth.secret,
            'totp_uri': totp_auth.get_provisioning_uri()
        }
    
    def authenticate(self, username, password, totp_code=None):
        """Authenticate user with password and optional 2FA"""
        if username not in self.users:
            return {'success': False, 'message': 'User not found'}
        
        user_data = self.users[username]
        
        # Verify password
        if not bcrypt.checkpw(password.encode(), user_data['password_hash']):
            return {'success': False, 'message': 'Invalid password'}
        
        # Verify TOTP if provided
        if totp_code:
            totp = pyotp.TOTP(user_data['totp_secret'])
            if not totp.verify(totp_code, valid_window=1):
                return {'success': False, 'message': 'Invalid 2FA code'}
        
        return {
            'success': True,
            'message': 'Authentication successful',
            'user': username
        }


def demo_auth_system():
    """Demonstrate complete authentication system"""
    print("\n" + "="*60)
    print("SECTION 6: Complete Secure Authentication System")
    print("="*60)
    
    auth_system = SecureAuthSystem()
    
    # Register user
    print("\n👤 Registering new user:")
    result = auth_system.register_user("alice", "SecureP@ss123!")
    if result['success']:
        print(f"   ✅ {result['message']}")
        print(f"   TOTP Secret: {result['totp_secret']}")
    
    # Try weak password
    print("\n🔴 Attempting weak password:")
    result = auth_system.register_user("bob", "pass")
    if not result['success']:
        print(f"   ❌ {result['message']}")
        if 'feedback' in result:
            for fb in result['feedback']:
                print(f"      {fb}")
    
    # Authenticate without 2FA
    print("\n🔓 Authentication (password only):")
    result = auth_system.authenticate("alice", "SecureP@ss123!")
    print(f"   {'✅' if result['success'] else '❌'} {result['message']}")
    
    # Authenticate with 2FA
    print("\n🔐 Authentication (password + 2FA):")
    totp = pyotp.TOTP(auth_system.users['alice']['totp_secret'])
    current_code = totp.now()
    print(f"   Current TOTP code: {current_code}")
    result = auth_system.authenticate("alice", "SecureP@ss123!", current_code)
    print(f"   {'✅' if result['success'] else '❌'} {result['message']}")


# ============================================================================
# MAIN WORKSHOP RUNNER
# ============================================================================

def run_workshop():
    """Run all workshop demonstrations"""
    print("\n" + "="*60)
    print("🔒 AUTHENTICATION & ACCESS CONTROL WORKSHOP")
    print("   Network Security - Week 3")
    print("="*60)
    
    try:
        demo_password_analysis()
        input("\nPress Enter to continue to next section...")
        
        demo_hashing()
        input("\nPress Enter to continue to next section...")
        
        demo_salt_pepper()
        input("\nPress Enter to continue to next section...")
        
        demo_totp()
        input("\nPress Enter to continue to next section...")
        
        demo_brute_force()
        input("\nPress Enter to continue to next section...")
        
        demo_auth_system()
        
        print("\n" + "="*60)
        print("✅ Workshop Complete!")
        print("="*60)
        print("\n📚 Key Takeaways:")
        print("   • Always use strong, unique passwords")
        print("   • Use bcrypt or Argon2 for password hashing")
        print("   • Implement salt to prevent rainbow table attacks")
        print("   • Enable 2FA (preferably TOTP or hardware tokens)")
        print("   • Avoid SMS-based 2FA when possible")
        print("   • Never store passwords in plaintext")
        print("   • Use secure password recovery mechanisms")
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Workshop interrupted by user")
    except Exception as e:
        print(f"\n\n❌ Error: {e}")


if __name__ == "__main__":
    run_workshop()