import os
import shutil
import queue
import time
from encryption_vault import EncryptionVaultApp

class MockApp:
    def __init__(self):
        self.queue = queue.Queue()
        self.operation_running = False
        
    def log_queue_contents(self):
        while not self.queue.empty():
            msg = self.queue.get()
            msg_type = msg[0]
            if msg_type == "log":
                print(f"  [LOG] {msg[2].upper()}: {msg[1]}")
            elif msg_type == "status":
                print(f"  [STATUS] {msg[1]}")
            elif msg_type == "complete":
                print(f"  [COMPLETE] Result: {msg[1]}")

def setup_test_directory(dir_name):
    if os.path.exists(dir_name):
        shutil.rmtree(dir_name)
    os.makedirs(dir_name)
    os.makedirs(os.path.join(dir_name, "subdir"))
    
    # Create test files
    with open(os.path.join(dir_name, "file1.txt"), "w") as f:
        f.write("This is file 1 plaintext.")
        
    with open(os.path.join(dir_name, "subdir", "file2.txt"), "w") as f:
        f.write("This is file 2 in nested directory.")
        
    with open(os.path.join(dir_name, "subdir", "file3.bin"), "wb") as f:
        f.write(b"\x00\x01\x02\x03\x04\xff\xfe\xfd" * 100)

def main():
    test_dir = "test_sandbox"
    password = "MySecureVaultPassword123!"
    
    print("=== Step 1: Setting up test folder ===")
    setup_test_directory(test_dir)
    print(f"Created sandbox folder '{test_dir}' with 3 files.")
    
    app = MockApp()
    
    print("\n=== Step 2: Running Encryption Worker ===")
    # Run the worker directly
    EncryptionVaultApp.encrypt_worker(app, test_dir, password)
    app.log_queue_contents()
    
    # Verify encryption output
    print("\n=== Step 3: Verifying Encrypted Directory State ===")
    files = []
    for r, d, f in os.walk(test_dir):
        for file in f:
            files.append(os.path.join(r, file))
            
    print("Files currently in sandbox:")
    for f in files:
        print(f" - {f}")
        
    # Check that vault.meta and .enc files exist
    assert os.path.exists(os.path.join(test_dir, "vault.meta")), "vault.meta missing!"
    assert os.path.exists(os.path.join(test_dir, "file1.txt.enc")), "file1.txt.enc missing!"
    assert not os.path.exists(os.path.join(test_dir, "file1.txt")), "original file1.txt was not deleted!"
    print("Encryption verification: SUCCESS (vault.meta exists, plaintext files deleted, .enc created)")
    
    print("\n=== Step 4: Testing Wrong Password Decryption ===")
    app_wrong = MockApp()
    EncryptionVaultApp.decrypt_worker(app_wrong, test_dir, "WrongPassword!!!")
    app_wrong.log_queue_contents()
    
    # Verify that files are still encrypted
    assert os.path.exists(os.path.join(test_dir, "file1.txt.enc")), "Wrong password deleted the .enc files!"
    assert not os.path.exists(os.path.join(test_dir, "file1.txt")), "Wrong password created file1.txt!"
    print("Wrong password handling: SUCCESS (correctly rejected and files untouched)")
    
    print("\n=== Step 5: Testing Correct Password Decryption ===")
    app_correct = MockApp()
    EncryptionVaultApp.decrypt_worker(app_correct, test_dir, password)
    app_correct.log_queue_contents()
    
    # Verify decryption output
    print("\n=== Step 6: Verifying Decrypted Directory State ===")
    files_after = []
    for r, d, f in os.walk(test_dir):
        for file in f:
            files_after.append(os.path.join(r, file))
            
    print("Files currently in sandbox:")
    for f in files_after:
        print(f" - {f}")
        
    # Check files restored
    assert not os.path.exists(os.path.join(test_dir, "vault.meta")), "vault.meta was not deleted!"
    assert not os.path.exists(os.path.join(test_dir, "file1.txt.enc")), "file1.txt.enc was not deleted!"
    assert os.path.exists(os.path.join(test_dir, "file1.txt")), "file1.txt was not restored!"
    
    # Check content integrity
    with open(os.path.join(test_dir, "file1.txt"), "r") as f:
        c1 = f.read()
    with open(os.path.join(test_dir, "subdir", "file2.txt"), "r") as f:
        c2 = f.read()
    with open(os.path.join(test_dir, "subdir", "file3.bin"), "rb") as f:
        c3 = f.read()
        
    assert c1 == "This is file 1 plaintext.", "file1.txt content corrupted!"
    assert c2 == "This is file 2 in nested directory.", "file2.txt content corrupted!"
    assert c3 == b"\x00\x01\x02\x03\x04\xff\xfe\xfd" * 100, "file3.bin content corrupted!"
    
    print("Decryption verification: SUCCESS (vault.meta deleted, files restored, contents match perfectly!)")
    
    # Cleanup sandbox
    shutil.rmtree(test_dir)
    print("\n=== Test Sandbox Cleaned Up. All Tests Passed! ===")

if __name__ == "__main__":
    main()
