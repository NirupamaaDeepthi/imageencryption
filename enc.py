import os
import struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from enum import Enum
import io
from PIL import Image
import argparse
import sys


class CipherType(Enum):
    AES = 1
    CAMELLIA = 2
    CHACHA20 = 3


class CipherMode(Enum):
    CBC = 1
    CTR = 2
    GCM = 3


class ImageEncryptor:
    MAGIC = b"IMGENC1"
    HEADER_FORMAT = "!7s B B 16s 16s I I I"
    HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
    
    def __init__(self, password, cipher_type=CipherType.AES, cipher_mode=CipherMode.GCM, key_size=256):
        self.password = password.encode('utf-8')
        self.cipher_type = cipher_type
        self.cipher_mode = cipher_mode
        self.key_size = key_size
        self.backend = default_backend()
        
        if key_size not in (128, 192, 256):
            raise ValueError("Key size must be 128, 192, or 256 bits")
        
        if cipher_type == CipherType.CHACHA20:
            self.cipher_mode = None
    
    def _derive_key(self, salt):
        key_length = self.key_size // 8
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=key_length, salt=salt, iterations=100000)
        return kdf.derive(self.password)
    
    def _get_cipher_algorithm(self):
        if self.cipher_type == CipherType.AES:
            return algorithms.AES
        elif self.cipher_type == CipherType.CAMELLIA:
            return algorithms.Camellia
        elif self.cipher_type == CipherType.CHACHA20:
            return algorithms.ChaCha20
    
    def _get_cipher_mode(self, iv, tag=None):
        if self.cipher_type == CipherType.CHACHA20:
            return modes.ChaCha20Poly1305(iv[:12])
        if self.cipher_mode == CipherMode.CBC:
            return modes.CBC(iv)
        elif self.cipher_mode == CipherMode.CTR:
            return modes.CTR(iv)
        elif self.cipher_mode == CipherMode.GCM:
            return modes.GCM(iv) if tag is None else modes.GCM(iv, tag)
    
    def _pad_data(self, data, block_size=128):
        if self.cipher_mode in (CipherMode.CTR, CipherMode.GCM) or self.cipher_type == CipherType.CHACHA20:
            return data
        padder = padding.PKCS7(block_size).padder()
        return padder.update(data) + padder.finalize()
    
    def _unpad_data(self, data, block_size=128):
        if self.cipher_mode in (CipherMode.CTR, CipherMode.GCM) or self.cipher_type == CipherType.CHACHA20:
            return data
        unpadder = padding.PKCS7(block_size).unpadder()
        return unpadder.update(data) + unpadder.finalize()
    
    def encrypt_image(self, image_path, output_path):
        with open(image_path, 'rb') as f:
            image_data = f.read()
        
        try:
            img = Image.open(io.BytesIO(image_data))
            width, height = img.size
        except:
            width, height = 0, 0
        
        salt = os.urandom(16)
        key = self._derive_key(salt)
        
        if self.cipher_type == CipherType.CHACHA20:
            iv = os.urandom(16)
        elif self.cipher_mode == CipherMode.GCM:
            iv = os.urandom(12)
        else:
            iv = os.urandom(16)
        
        padded_data = self._pad_data(image_data)
        algorithm = self._get_cipher_algorithm()(key)
        mode = self._get_cipher_mode(iv)
        cipher = Cipher(algorithm, mode, backend=self.backend)
        encryptor_obj = cipher.encryptor()
        
        ciphertext = encryptor_obj.update(padded_data) + encryptor_obj.finalize()
        
        tag = b''
        if self.cipher_mode == CipherMode.GCM or self.cipher_type == CipherType.CHACHA20:
            tag = encryptor_obj.tag
        
        iv_padded = iv + b'\x00' * (16 - len(iv))
        
        cipher_mode_val = self.cipher_mode.value if self.cipher_mode else 0
        
        header = struct.pack(
            self.HEADER_FORMAT,
            self.MAGIC,
            self.cipher_type.value,
            cipher_mode_val,
            salt,
            iv_padded,
            width,
            height,
            len(tag)
        )
        
        if tag:
            header += tag
        
        with open(output_path, 'wb') as f:
            f.write(header + ciphertext)
    
    def decrypt_image(self, encrypted_path, output_path):
        with open(encrypted_path, 'rb') as f:
            header_data = f.read(self.HEADER_SIZE)
            
            magic, cipher_type_val, cipher_mode_val, salt, iv, width, height, tag_len = \
                struct.unpack(self.HEADER_FORMAT, header_data)
            
            if magic != self.MAGIC:
                raise ValueError("Not a valid encrypted image file")
            
            tag = b''
            if tag_len > 0:
                tag = f.read(tag_len)
            
            encrypted_data = f.read()
        
        # Restore cipher settings from header
        self.cipher_type = CipherType(cipher_type_val)
        self.cipher_mode = CipherMode(cipher_mode_val) if cipher_mode_val else None
        
        key = self._derive_key(salt)
        algorithm = self._get_cipher_algorithm()(key)
        
        if self.cipher_mode == CipherMode.GCM or self.cipher_type == CipherType.CHACHA20:
            mode = self._get_cipher_mode(iv[:12], tag)
        else:
            mode = self._get_cipher_mode(iv[:16])
        
        cipher = Cipher(algorithm, mode, backend=self.backend)
        decryptor = cipher.decryptor()
        
        padded_plaintext = decryptor.update(encrypted_data) + decryptor.finalize()
        plaintext = self._unpad_data(padded_plaintext)
        
        with open(output_path, 'wb') as f:
            f.write(plaintext)


def main():
    parser = argparse.ArgumentParser(description="Secure Image Encryption Tool")
    parser.add_argument("action", choices=["encrypt", "decrypt"], help="Action to perform")
    parser.add_argument("input", help="Input image path")
    parser.add_argument("output", help="Output image path")
    parser.add_argument("-p", "--password", required=True, help="Encryption password")
    parser.add_argument("-c", "--cipher", choices=["AES", "Camellia", "ChaCha20"], default="AES")
    parser.add_argument("-m", "--mode", choices=["GCM", "CBC", "CTR"], default="GCM")
    parser.add_argument("-k", "--keysize", type=int, choices=[128, 192, 256], default=256)
    
    args = parser.parse_args()
    
    cipher_map = {"AES": CipherType.AES, "Camellia": CipherType.CAMELLIA, "ChaCha20": CipherType.CHACHA20}
    mode_map = {"GCM": CipherMode.GCM, "CBC": CipherMode.CBC, "CTR": CipherMode.CTR}
    
    encryptor = ImageEncryptor(
        password=args.password,
        cipher_type=cipher_map[args.cipher],
        cipher_mode=mode_map[args.mode],
        key_size=args.keysize
    )
    
    try:
        if args.action == "encrypt":
            print(f"Encrypting {args.input} with {args.cipher}-{args.keysize}-{args.mode}...")
            encryptor.encrypt_image(args.input, args.output)
            print(f"✓ Successfully encrypted to {args.output}")
        elif args.action == "decrypt":
            print(f"Decrypting {args.input}...")
            encryptor.decrypt_image(args.input, args.output)
            print(f"✓ Successfully decrypted to {args.output}")
    except Exception as e:
        print(f"✗ Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()