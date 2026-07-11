import os
import sys
import threading
import queue
import secrets
import hashlib
import hmac
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
import tkinter.ttk as ttk
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# PBKDF2 Configuration
PBKDF2_ITERATIONS = 310000
KEY_SIZE = 32      # AES-256
HMAC_SIZE = 32     # SHA-256 HMAC
BLOCK_SIZE = 16    # AES block size

class EncryptionVaultApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Encryption Vault")
        self.root.configure(bg="#0f172a")  # Slate 900
        
        # Center the window
        self.center_window(700, 600)
        
        # Set protocol for window close
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)
        
        # Threading state
        self.operation_running = False
        self.queue = queue.Queue()
        
        # Selected folder path
        self.selected_folder = tk.StringVar()
        
        # Configure overall styles
        self.setup_styles()
        
        # Build UI layout
        self.build_ui()
        
        # Start queue polling
        self.root.after(50, self.poll_queue)

    def center_window(self, width, height):
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        x = (screen_width - width) // 2
        y = (screen_height - height) // 2
        self.root.geometry(f"{width}x{height}+{x}+{y}")
        self.root.minsize(600, 500)

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        style.configure(
            "Custom.Horizontal.TProgressbar",
            troughcolor="#1e293b",  # Slate 800
            background="#0284c7",    # Sky 600
            bordercolor="#0f172a",   # Slate 900
            lightcolor="#38bdf8",    # Sky 400
            darkcolor="#0284c7",
            thickness=12
        )

    def build_ui(self):
        # Main Frame container
        main_frame = tk.Frame(self.root, bg="#0f172a", padx=20, pady=20)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Title Label
        title_frame = tk.Frame(main_frame, bg="#0f172a")
        title_frame.pack(fill=tk.X, pady=(0, 15))
        
        lock_label = tk.Label(title_frame, text="🔒", font=("Segoe UI", 24), bg="#0f172a", fg="#38bdf8")
        lock_label.pack(side=tk.LEFT, padx=(0, 10))
        
        title_text_frame = tk.Frame(title_frame, bg="#0f172a")
        title_text_frame.pack(side=tk.LEFT)
        
        title_label = tk.Label(title_text_frame, text="ENCRYPTION VAULT", font=("Segoe UI", 16, "bold"), bg="#0f172a", fg="#f8fafc")
        title_label.pack(anchor="w")
        
        subtitle_label = tk.Label(title_text_frame, text="Secure AES-256 folder-level encryption utility", font=("Segoe UI", 9), bg="#0f172a", fg="#94a3b8")
        subtitle_label.pack(anchor="w")

        # ------------------ Input Panels ------------------
        panel_frame = tk.Frame(main_frame, bg="#1e293b", bd=1, relief="flat", padx=15, pady=15)
        panel_frame.pack(fill=tk.X, pady=(0, 15))
        
        # Folder Selector Row
        folder_label = tk.Label(panel_frame, text="📁 Target Folder", font=("Segoe UI", 10, "bold"), bg="#1e293b", fg="#f8fafc")
        folder_label.grid(row=0, column=0, sticky="w", pady=(0, 5))
        
        self.folder_entry = tk.Entry(
            panel_frame,
            textvariable=self.selected_folder,
            bg="#0f172a",
            fg="#f8fafc",
            insertbackground="#ffffff",
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground="#334155",
            highlightcolor="#38bdf8",
            font=("Segoe UI", 10),
            readonlybackground="#0f172a",
            state="readonly"
        )
        self.folder_entry.grid(row=1, column=0, sticky="ew", padx=(0, 10), pady=(0, 15))
        
        self.browse_btn = self.create_flat_button(
            panel_frame,
            text="Browse...",
            command=self.browse_folder,
            bg_color="#2563eb",
            fg_color="#ffffff",
            hover_bg_color="#3b82f6",
            font=("Segoe UI", 9, "bold"),
            width=10
        )
        self.browse_btn.grid(row=1, column=1, sticky="w", pady=(0, 15))

        # Password Entry Row
        pass_label = tk.Label(panel_frame, text="🔑 Encryption/Decryption Password", font=("Segoe UI", 10, "bold"), bg="#1e293b", fg="#f8fafc")
        pass_label.grid(row=2, column=0, sticky="w", pady=(0, 5))
        
        self.pass_entry = tk.Entry(
            panel_frame,
            show="*",
            bg="#0f172a",
            fg="#f8fafc",
            insertbackground="#ffffff",
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground="#334155",
            highlightcolor="#38bdf8",
            font=("Segoe UI", 10)
        )
        self.pass_entry.grid(row=3, column=0, sticky="ew", padx=(0, 10))
        
        self.toggle_pass_btn = self.create_flat_button(
            panel_frame,
            text="👁 Show",
            command=self.toggle_password_visibility,
            bg_color="#475569",
            fg_color="#f8fafc",
            hover_bg_color="#64748b",
            font=("Segoe UI", 9, "bold"),
            width=10
        )
        self.toggle_pass_btn.grid(row=3, column=1, sticky="w")
        
        # Grid column configurations
        panel_frame.columnconfigure(0, weight=1)
        panel_frame.columnconfigure(1, weight=0)

        # ------------------ Action Buttons ------------------
        actions_frame = tk.Frame(main_frame, bg="#0f172a")
        actions_frame.pack(fill=tk.X, pady=(0, 15))
        
        self.encrypt_btn = self.create_flat_button(
            actions_frame,
            text="🔒 Encrypt Folder",
            command=self.start_encrypt,
            bg_color="#e11d48",  # Rose 600
            fg_color="#ffffff",
            hover_bg_color="#f43f5e",
            font=("Segoe UI", 11, "bold")
        )
        self.encrypt_btn.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        
        self.decrypt_btn = self.create_flat_button(
            actions_frame,
            text="🔓 Decrypt Folder",
            command=self.start_decrypt,
            bg_color="#059669",  # Emerald 600
            fg_color="#ffffff",
            hover_bg_color="#10b981",
            font=("Segoe UI", 11, "bold")
        )
        self.decrypt_btn.pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(10, 0))

        # ------------------ Progress Panel ------------------
        progress_frame = tk.Frame(main_frame, bg="#1e293b", bd=1, relief="flat", padx=15, pady=10)
        progress_frame.pack(fill=tk.X, pady=(0, 15))
        
        self.status_label = tk.Label(
            progress_frame,
            text="Status: Ready",
            font=("Segoe UI", 9, "bold"),
            bg="#1e293b",
            fg="#94a3b8"
        )
        self.status_label.pack(anchor="w", pady=(0, 5))
        
        self.progressbar = ttk.Progressbar(
            progress_frame,
            style="Custom.Horizontal.TProgressbar",
            orient="horizontal",
            mode="determinate"
        )
        self.progressbar.pack(fill=tk.X)

        # ------------------ Log Console Panel ------------------
        console_title_label = tk.Label(
            main_frame,
            text="Console Logs",
            font=("Segoe UI", 10, "bold"),
            bg="#0f172a",
            fg="#94a3b8"
        )
        console_title_label.pack(anchor="w", pady=(0, 5))
        
        self.console = scrolledtext.ScrolledText(
            main_frame,
            bg="#020617",  # Slate 950
            fg="#e2e8f0",  # Slate 200
            insertbackground="#ffffff",
            font=("Consolas", 9),
            bd=0,
            relief="flat",
            highlightthickness=1,
            highlightbackground="#1e293b",
            highlightcolor="#334155"
        )
        self.console.pack(fill=tk.BOTH, expand=True)
        
        # Configure tag colors for text
        self.console.tag_config("info", foreground="#e2e8f0")
        self.console.tag_config("success", foreground="#10b981")  # Emerald 500
        self.console.tag_config("error", foreground="#f43f5e")    # Rose 500
        self.console.tag_config("warning", font=("Consolas", 9, "bold"), foreground="#eab308")  # Amber 500
        
        # Initial greeting log
        self.log_to_console("Welcome to Encryption Vault! Choose a folder and enter a password to secure your data.", "info")

    def create_flat_button(self, parent, text, command, bg_color, fg_color, hover_bg_color, font, **kwargs):
        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg_color,
            fg=fg_color,
            activebackground=hover_bg_color,
            activeforeground=fg_color,
            font=font,
            relief="flat",
            bd=0,
            padx=10,
            pady=6,
            cursor="hand2",
            **kwargs
        )
        def on_enter(e):
            if not self.operation_running:
                btn.config(bg=hover_bg_color)
        def on_leave(e):
            if not self.operation_running:
                btn.config(bg=bg_color)
        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)
        return btn

    def toggle_password_visibility(self):
        if self.pass_entry.cget("show") == "*":
            self.pass_entry.config(show="")
            self.toggle_pass_btn.config(text="👁 Hide")
        else:
            self.pass_entry.config(show="*")
            self.toggle_pass_btn.config(text="👁 Show")

    def browse_folder(self):
        if self.operation_running:
            return
        folder = filedialog.askdirectory()
        if folder:
            # Normalize path delimiters for display
            normalized = os.path.normpath(folder)
            self.selected_folder.set(normalized)
            self.log_to_console(f"Target folder set to: {normalized}", "info")

    def log_to_console(self, text, tag="info"):
        self.console.config(state="normal")
        timestamp = time.strftime("[%H:%M:%S] ")
        self.console.insert(tk.END, timestamp, "info")
        self.console.insert(tk.END, text + "\n", tag)
        self.console.config(state="disabled")
        self.console.see(tk.END)

    def set_ui_state(self, normal=True):
        state_val = "normal" if normal else "disabled"
        self.folder_entry.config(state="readonly")  # Keep readonly, not disabled
        self.browse_btn.config(state=state_val)
        self.pass_entry.config(state=state_val)
        self.toggle_pass_btn.config(state=state_val)
        self.encrypt_btn.config(state=state_val)
        self.decrypt_btn.config(state=state_val)
        
        # Change button colors when disabled
        if normal:
            self.browse_btn.config(bg="#2563eb")
            self.toggle_pass_btn.config(bg="#475569")
            self.encrypt_btn.config(bg="#e11d48")
            self.decrypt_btn.config(bg="#059669")
            self.root.config(cursor="")
        else:
            disabled_color = "#334155"
            self.browse_btn.config(bg=disabled_color)
            self.toggle_pass_btn.config(bg=disabled_color)
            self.encrypt_btn.config(bg=disabled_color)
            self.decrypt_btn.config(bg=disabled_color)
            self.root.config(cursor="watch")

    def poll_queue(self):
        try:
            while True:
                msg = self.queue.get_nowait()
                msg_type = msg[0]
                
                if msg_type == "log":
                    self.log_to_console(msg[1], msg[2])
                elif msg_type == "progress":
                    self.progressbar["value"] = msg[1]
                elif msg_type == "status":
                    self.status_label.config(text=f"Status: {msg[1]}", fg="#f8fafc" if msg[2] else "#94a3b8")
                elif msg_type == "complete":
                    self.operation_running = False
                    self.set_ui_state(True)
                    self.progressbar["value"] = 0
                    success, title, text = msg[1]
                    if success:
                        messagebox.showinfo(title, text)
                    else:
                        messagebox.showerror(title, text)
                
                self.queue.task_done()
        except queue.Empty:
            pass
        self.root.after(50, self.poll_queue)

    def on_closing(self):
        if self.operation_running:
            if messagebox.askyesno("Warning", "An encryption/decryption process is currently active!\n\nClosing the program mid-process can permanently damage or destroy your files.\n\nAre you sure you want to force exit?"):
                self.root.destroy()
        else:
            self.root.destroy()

    # ------------------ Core Workflows ------------------
    def validate_inputs(self):
        folder = self.selected_folder.get()
        password = self.pass_entry.get()
        
        if not folder:
            self.log_to_console("Error: Target folder not specified.", "error")
            messagebox.showerror("Error", "Please select a target folder first.")
            return None, None
            
        if not os.path.exists(folder) or not os.path.isdir(folder):
            self.log_to_console(f"Error: Selected directory does not exist: {folder}", "error")
            messagebox.showerror("Error", "The specified folder does not exist.")
            return None, None
            
        if not password:
            self.log_to_console("Error: Password field is empty.", "error")
            messagebox.showerror("Error", "Please enter a password.")
            return None, None
            
        return folder, password

    def start_encrypt(self):
        if self.operation_running:
            return
            
        folder, password = self.validate_inputs()
        if not folder or not password:
            return
            
        # Confirmation prompt for deleting original files
        confirm = messagebox.askokcancel(
            "Confirm Encryption", 
            "WARNING: This will encrypt files in the target directory and permanentely delete the original files.\n\nAre you sure you want to proceed?"
        )
        if not confirm:
            self.log_to_console("Encryption operation cancelled by user.", "info")
            return
            
        self.operation_running = True
        self.set_ui_state(False)
        self.status_label.config(text="Status: Preparing encryption...", fg="#f8fafc")
        
        # Start background worker thread
        t = threading.Thread(target=self.encrypt_worker, args=(folder, password), daemon=True)
        t.start()

    def start_decrypt(self):
        if self.operation_running:
            return
            
        folder, password = self.validate_inputs()
        if not folder or not password:
            return
            
        self.operation_running = True
        self.set_ui_state(False)
        self.status_label.config(text="Status: Preparing decryption...", fg="#f8fafc")
        
        # Start background worker thread
        t = threading.Thread(target=self.decrypt_worker, args=(folder, password), daemon=True)
        t.start()

    # ------------------ Background Workers ------------------
    def encrypt_worker(self, folder, password):
        self.queue.put(("log", "Scanning folder for files...", "info"))
        
        # Scan files
        files_to_encrypt = []
        for root_dir, dirs, files in os.walk(folder):
            for file in files:
                # Skip vault.meta
                if file == "vault.meta":
                    continue
                # Skip existing .enc files
                if file.endswith(".enc"):
                    continue
                
                full_path = os.path.join(root_dir, file)
                files_to_encrypt.append(full_path)

        total_files = len(files_to_encrypt)
        if total_files == 0:
            self.queue.put(("log", "No files found to encrypt (already encrypted or directory empty).", "warning"))
            self.queue.put(("status", "Ready", False))
            self.queue.put(("complete", (True, "Encryption Vault", "No files found to encrypt.")))
            return

        self.queue.put(("log", f"Found {total_files} file(s) to encrypt.", "info"))
        self.queue.put(("log", f"Deriving encryption keys using PBKDF2 (310,000 iterations)... This may take a moment.", "info"))
        
        try:
            # Generate random session salt
            salt = secrets.token_bytes(32)
            
            # Derive keys (AES key + HMAC key)
            derived = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, PBKDF2_ITERATIONS, dklen=KEY_SIZE + HMAC_SIZE)
            aes_key = derived[:KEY_SIZE]
            hmac_key = derived[KEY_SIZE:]
            
            self.queue.put(("log", "Keys successfully derived.", "success"))
            
            # Create vault.meta verification file
            meta_path = os.path.join(folder, "vault.meta")
            h_meta = hmac.new(hmac_key, b"FolderEncryptionVaultV1", hashlib.sha256)
            meta_mac = h_meta.digest()
            
            with open(meta_path, "wb") as f_meta:
                f_meta.write(salt)
                f_meta.write(meta_mac)
                
            self.queue.put(("log", f"Created metadata file: vault.meta", "info"))
            
        except Exception as e:
            self.queue.put(("log", f"Failed key derivation or vault.meta creation: {str(e)}", "error"))
            self.queue.put(("status", "Ready", False))
            self.queue.put(("complete", (False, "Error", f"Initialization failed: {str(e)}")))
            return

        # Start encrypting files
        success_count = 0
        fail_count = 0
        
        for idx, file_path in enumerate(files_to_encrypt):
            relative_path = os.path.relpath(file_path, folder)
            self.queue.put(("status", f"Encrypting file {idx+1} of {total_files}...", True))
            self.queue.put(("log", f"Encrypting: {relative_path}", "info"))
            
            try:
                # Generate random IV per file
                iv = secrets.token_bytes(BLOCK_SIZE)
                
                with open(file_path, 'rb') as f_orig:
                    plaintext = f_orig.read()
                    
                padded_data = pad(plaintext, BLOCK_SIZE)
                
                # AES encryption
                cipher = AES.new(aes_key, AES.MODE_CBC, iv)
                ciphertext = cipher.encrypt(padded_data)
                
                # Integrity HMAC
                h = hmac.new(hmac_key, iv + ciphertext, hashlib.sha256)
                mac = h.digest()
                
                # Write to .enc file: Salt (32B) + IV (16B) + HMAC (32B) + Ciphertext
                enc_path = file_path + ".enc"
                with open(enc_path, 'wb') as f_enc:
                    f_enc.write(salt)
                    f_enc.write(iv)
                    f_enc.write(mac)
                    f_enc.write(ciphertext)
                
                # Delete original file
                os.remove(file_path)
                
                self.queue.put(("log", f"Successfully encrypted and replaced: {relative_path}", "success"))
                success_count += 1
                
            except Exception as e:
                self.queue.put(("log", f"Failed to encrypt {relative_path}: {str(e)}", "error"))
                # Rollback/cleanup incomplete .enc file if it was created
                try:
                    bad_enc = file_path + ".enc"
                    if os.path.exists(bad_enc):
                        os.remove(bad_enc)
                except:
                    pass
                fail_count += 1
                
            # Update progress
            progress_pct = ((idx + 1) / total_files) * 100
            self.queue.put(("progress", progress_pct))

        self.queue.put(("status", "Ready", False))
        
        if fail_count == 0:
            self.queue.put(("log", f"Encryption process complete. {success_count} file(s) secured.", "success"))
            self.queue.put(("complete", (True, "Success", f"All {success_count} files encrypted and secured successfully.")))
        else:
            self.queue.put(("log", f"Encryption process complete with errors. Success: {success_count}, Failed: {fail_count}.", "warning"))
            self.queue.put(("complete", (False, "Warning", f"Completed with errors.\nSuccessfully encrypted: {success_count}\nFailed: {fail_count}")))

    def decrypt_worker(self, folder, password):
        self.queue.put(("log", "Checking vault metadata...", "info"))
        
        meta_path = os.path.join(folder, "vault.meta")
        if not os.path.exists(meta_path):
            self.queue.put(("log", "Error: vault.meta not found. Cannot verify or decrypt folder.", "error"))
            self.queue.put(("status", "Ready", False))
            self.queue.put(("complete", (False, "Error", "Metadata file (vault.meta) is missing from the folder.\nDecryption aborted.")))
            return
            
        try:
            # Read verification info
            with open(meta_path, "rb") as f_meta:
                salt = f_meta.read(32)
                stored_verification_mac = f_meta.read(32)
                
            if len(salt) != 32 or len(stored_verification_mac) != 32:
                raise ValueError("Corrupted vault.meta file.")
                
            self.queue.put(("log", "Deriving keys using PBKDF2 (310,000 iterations)... This may take a moment.", "info"))
            
            # Derive keys
            derived = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, PBKDF2_ITERATIONS, dklen=KEY_SIZE + HMAC_SIZE)
            aes_key = derived[:KEY_SIZE]
            hmac_key = derived[KEY_SIZE:]
            
            # Verify password
            h_meta = hmac.new(hmac_key, b"FolderEncryptionVaultV1", hashlib.sha256)
            computed_verification_mac = h_meta.digest()
            
            if not hmac.compare_digest(stored_verification_mac, computed_verification_mac):
                self.queue.put(("log", "Error: Password verification failed. Incorrect password.", "error"))
                self.queue.put(("status", "Ready", False))
                self.queue.put(("complete", (False, "Error", "Incorrect password. Access denied.")))
                return
                
            self.queue.put(("log", "Password verified successfully. Scanning for encrypted files...", "success"))
            
        except Exception as e:
            self.queue.put(("log", f"Error during verification: {str(e)}", "error"))
            self.queue.put(("status", "Ready", False))
            self.queue.put(("complete", (False, "Error", f"Verification failed: {str(e)}")))
            return

        # Scan encrypted files (.enc)
        files_to_decrypt = []
        for root_dir, dirs, files in os.walk(folder):
            for file in files:
                if file == "vault.meta":
                    continue
                if file.endswith(".enc"):
                    full_path = os.path.join(root_dir, file)
                    files_to_decrypt.append(full_path)

        total_files = len(files_to_decrypt)
        if total_files == 0:
            self.queue.put(("log", "No encrypted (.enc) files found in this folder.", "warning"))
            # If metadata was present but no encrypted files, let's clean up metadata
            try:
                os.remove(meta_path)
                self.queue.put(("log", "Cleaned up vault.meta since no encrypted files remain.", "info"))
            except:
                pass
            self.queue.put(("status", "Ready", False))
            self.queue.put(("complete", (True, "Decryption Vault", "No encrypted files found to decrypt.")))
            return

        self.queue.put(("log", f"Found {total_files} file(s) to decrypt.", "info"))
        
        success_count = 0
        fail_count = 0
        
        for idx, enc_file_path in enumerate(files_to_decrypt):
            relative_path = os.path.relpath(enc_file_path, folder)
            self.queue.put(("status", f"Decrypting file {idx+1} of {total_files}...", True))
            self.queue.put(("log", f"Decrypting: {relative_path}", "info"))
            
            try:
                with open(enc_file_path, 'rb') as f_enc:
                    file_salt = f_enc.read(32)
                    iv = f_enc.read(16)
                    mac = f_enc.read(32)
                    ciphertext = f_enc.read()
                
                # Check formatting size constraints
                if len(file_salt) != 32 or len(iv) != 16 or len(mac) != 32:
                    raise ValueError("File header is corrupted or incomplete.")
                    
                # Verify individual file integrity HMAC
                h = hmac.new(hmac_key, iv + ciphertext, hashlib.sha256)
                computed_mac = h.digest()
                
                if not hmac.compare_digest(mac, computed_mac):
                    raise ValueError("File HMAC integrity check failed. The file may be tampered with or corrupted.")
                
                # Decrypt
                cipher = AES.new(aes_key, AES.MODE_CBC, iv)
                padded_plaintext = cipher.decrypt(ciphertext)
                
                # Unpad
                plaintext = unpad(padded_plaintext, BLOCK_SIZE)
                
                # Restore original file (strip .enc extension)
                original_path = enc_file_path[:-4]
                with open(original_path, 'wb') as f_orig:
                    f_orig.write(plaintext)
                    
                # Delete encrypted file
                os.remove(enc_file_path)
                
                self.queue.put(("log", f"Successfully decrypted: {relative_path[:-4]}", "success"))
                success_count += 1
                
            except Exception as e:
                self.queue.put(("log", f"Failed to decrypt {relative_path}: {str(e)}", "error"))
                # Rollback/cleanup incomplete plaintext file if created
                try:
                    bad_orig = enc_file_path[:-4]
                    if os.path.exists(bad_orig):
                        os.remove(bad_orig)
                except:
                    pass
                fail_count += 1
                
            # Update progress
            progress_pct = ((idx + 1) / total_files) * 100
            self.queue.put(("progress", progress_pct))

        # Delete vault.meta on total success
        if fail_count == 0:
            try:
                os.remove(meta_path)
                self.queue.put(("log", "Removed metadata file: vault.meta", "info"))
            except Exception as e:
                self.queue.put(("log", f"Warning: Could not remove vault.meta: {str(e)}", "warning"))

        self.queue.put(("status", "Ready", False))
        
        if fail_count == 0:
            self.queue.put(("log", f"Decryption process complete. {success_count} file(s) restored.", "success"))
            self.queue.put(("complete", (True, "Success", f"All {success_count} files decrypted and restored successfully.")))
        else:
            self.queue.put(("log", f"Decryption process complete with errors. Success: {success_count}, Failed: {fail_count}.", "warning"))
            self.queue.put(("complete", (False, "Warning", f"Completed with errors.\nSuccessfully decrypted: {success_count}\nFailed: {fail_count}")))

if __name__ == "__main__":
    # Ensure Tkinter works on high-DPI screens on Windows
    try:
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)
    except:
        pass
        
    root = tk.Tk()
    app = EncryptionVaultApp(root)
    root.mainloop()
