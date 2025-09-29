import bcrypt
import hashlib
import os

# --- Bcrypt Implementation ---
# Salt is automatically handled by the library.

def hash_password_bcrypt(password: str) -> bytes:
    """Hashes a password using bcrypt."""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

def check_password_bcrypt(password: str, hashed_password: bytes) -> bool:
    """Checks a password against a bcrypt hash."""
    return bcrypt.checkpw(password.encode('utf-8'), hashed_password)

# --- PBKDF2 (pbkdf2_sha256) Implementation ---
# You must generate and store the salt manually.

def hash_password_pbkdf2(password: str) -> bytes:
    """Hashes a password using PBKDF2 with a random salt."""
    salt = os.urandom(16)  # Generate a 16-byte random salt
    
    # Derive key using PBKDF2. Iterations should be high (e.g., 600,000+).
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        600000 
    )
    # Return the salt prepended to the key
    return salt + key

def check_password_pbkdf2(password: str, stored_hash: bytes) -> bool:
    """Checks a password against a PBKDF2 hash."""
    # Extract the salt (first 16 bytes) and the key
    salt = stored_hash[:16]
    stored_key = stored_hash[16:]
    
    # Regenerate the key with the provided password and the original salt
    new_key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        600000
    )
    
    # Compare keys securely to prevent timing attacks
    return hashlib.compare_digest(stored_key, new_key)


# --- Main Example Usage ---
if __name__ == "__main__":
    plain_password = "mySuperSecretPassword123"

    print("--- Testing Bcrypt ---")
    # Store `hashed_bcrypt` in your database (e.g., VARBINARY or BLOB column)
    hashed_bcrypt = hash_password_bcrypt(plain_password)
    print(f"Bcrypt Hashed: {hashed_bcrypt}")

    # Check password during login
    is_correct_bcrypt = check_password_bcrypt(plain_password, hashed_bcrypt)
    print(f"Bcrypt Password Check (correct): {is_correct_bcrypt}")
    
    is_incorrect_bcrypt = check_password_bcrypt("wrongPassword", hashed_bcrypt)
    print(f"Bcrypt Password Check (incorrect): {is_incorrect_bcrypt}")

    print("\n" + "-"*25 + "\n")

    print("--- Testing PBKDF2 ---")
    # Store `hashed_pbkdf2` in your database (e.g., VARBINARY or BLOB column)
    hashed_pbkdf2 = hash_password_pbkdf2(plain_password)
    print(f"PBKDF2 Hashed (salt + key): {hashed_pbkdf2.hex()}")

    # Check password during login
    is_correct_pbkdf2 = check_password_pbkdf2(plain_password, hashed_pbkdf2)
    print(f"PBKDF2 Password Check (correct): {is_correct_pbkdf2}")

    is_incorrect_pbkdf2 = check_password_pbkdf2("wrongPassword", hashed_pbkdf2)
    print(f"PBKDF2 Password Check (incorrect): {is_incorrect_pbkdf2}")