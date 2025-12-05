import argparse
import ssl
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend



NAMED_CURVE_PARAMS = {

    # secp256r1 (also known as prime256v1 or NIST P-256)
    "secp256r1": {
        "p_hex": "0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        "a_hex": "0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
        "b_hex": "0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"
    },

    # secp384r1 (optional, for completeness)
    "secp384r1": {
        "p_hex": "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        "a_hex": "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
        "b_hex": "0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"
    },

    # secp521r1 (optional)
    "secp521r1": {
        "p_hex": "0x01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "a_hex": "0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
        "b_hex": "0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00"
    },
}


# ------------------ Helper Functions ------------------ #

def hex_to_int(h):
    """Convert hex string to integer."""
    return int(h, 16)


def print_curve_params(name, params):
    """Display the elliptic curve equation and field characteristic."""
    print(f"\nElliptic Curve: {name}")

    if params is None:
        print(" Curve parameters not found in local database.")
        print(" For full equation, refer to SEC2 curve specifications.")
        return

    p = hex_to_int(params["p_hex"])
    a = hex_to_int(params["a_hex"])
    b = hex_to_int(params["b_hex"])

    print("Weierstrass equation:")
    print("   y^2 = x^3 + a*x + b  (mod p)\n")
    print(f" Field characteristic p = {params['p_hex']}  (decimal: {p})")
    print(f" a = {params['a_hex']}  (decimal: {a})")
    print(f" b = {params['b_hex']}  (decimal: {b})\n")


def load_cert_from_host(hostname, port=443, timeout=5):
    """Fetch server certificate from a live website."""
    pem = ssl.get_server_certificate((hostname, port), timeout=timeout)
    return x509.load_pem_x509_certificate(pem.encode("ascii"), default_backend())


def load_cert_from_file(path):
    """Load certificate from a local PEM or DER file."""
    data = open(path, "rb").read()
    try:
        return x509.load_pem_x509_certificate(data, default_backend())
    except ValueError:
        return x509.load_der_x509_certificate(data, default_backend())


def get_curve_from_cert(cert):
    """Extract the named curve used in the EC public key."""
    pub = cert.public_key()

    # Check if key is elliptic curve
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        return None, None

    curve_obj = pub.curve
    curve_name = getattr(curve_obj, "name", None)

    return curve_name, NAMED_CURVE_PARAMS.get(curve_name)


# ------------------------ MAIN ------------------------ #

def main():
    parser = argparse.ArgumentParser(description="Extract EC curve parameters from a certificate")
    parser.add_argument("--host", help="Hostname to fetch certificate from")
    parser.add_argument("--port", type=int, default=443, help="Port number (default=443)")
    parser.add_argument("--file", help="Path to local certificate file (PEM/DER)")
    args = parser.parse_args()

    # Must supply either host or file
    if not args.host and not args.file:
        parser.print_help()
        return

    # Load certificate
    if args.host:
        cert = load_cert_from_host(args.host, args.port)
        print(f"\nLoaded certificate from {args.host}:{args.port}\n")
    else:
        cert = load_cert_from_file(args.file)
        print(f"\nLoaded certificate from file: {args.file}\n")

    # Print certificate subject + issuer
    print(f" Subject: {cert.subject.rfc4514_string()}")
    print(f" Issuer:  {cert.issuer.rfc4514_string()}\n")

    # Find EC curve
    curve_name, params = get_curve_from_cert(cert)

    if curve_name is None:
        print("The certificate does NOT use Elliptic Curve cryptography.")
        return

    print(f"Curve identified in certificate: {curve_name}")
    print_curve_params(curve_name, params)


if __name__ == "__main__":
    main()


