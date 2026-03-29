import hashlib
import json
import os
import argparse
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding


# ---------- HASH FUNCTION ----------
def hash_file(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


# ---------- CREATE MANIFEST ----------
def create_manifest(directory):
    manifest = {}

    for filename in os.listdir(directory):
        path = os.path.join(directory, filename)
        if os.path.isfile(path):
            manifest[filename] = hash_file(path)

    with open("metadata.json", "w") as f:
        json.dump(manifest, f, indent=4)

    print("metadata.json created")


# ---------- CHECK INTEGRITY ----------
def check_integrity(directory):
    with open("metadata.json", "r") as f:
        manifest = json.load(f)

    current_files = set(os.listdir(directory))
    manifest_files = set(manifest.keys())

    for file, old_hash in manifest.items():
        path = os.path.join(directory, file)

        if not os.path.exists(path):
            print(f"{file}: MISSING")
        else:
            new_hash = hash_file(path)
            if new_hash == old_hash:
                print(f"{file}: OK")
            else:
                print(f"{file}: MODIFIED")

    for file in current_files - manifest_files:
        print(f"{file}: NEW FILE")


# ---------- KEY GENERATION ----------
def generate_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    with open("private.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    with open("public.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    print("Keys generated")


# ---------- SIGN ----------
def sign_manifest():
    with open("private.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open("metadata.json", "rb") as f:
        data = f.read()

    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    with open("signature.sig", "wb") as f:
        f.write(signature)

    print("Signed")


# ---------- VERIFY ----------
def verify_signature():
    with open("public.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    with open("metadata.json", "rb") as f:
        data = f.read()

    with open("signature.sig", "rb") as f:
        signature = f.read()

    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("Verification SUCCESS")
    except:
        print("Verification FAILED")


# ---------- CLI ----------
def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("keygen")

    m = sub.add_parser("manifest")
    m.add_argument("dir")

    c = sub.add_parser("check")
    c.add_argument("dir")

    sub.add_parser("sign")
    sub.add_parser("verify")

    args = parser.parse_args()

    if args.cmd == "keygen":
        generate_keys()
    elif args.cmd == "manifest":
        create_manifest(args.dir)
    elif args.cmd == "check":
        check_integrity(args.dir)
    elif args.cmd == "sign":
        sign_manifest()
    elif args.cmd == "verify":
        verify_signature()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()