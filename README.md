Programming Assignment – PA-2 (Cryptography)

This project is a part of the PA-2 assignment from the Cryptography course.
The task was to:
Export or fetch a website’s security certificate
Extract the elliptic curve used for ECDSA
Print the full elliptic curve equation and the characteristic of the finite field
Write clean, modular, and readable code
This repository contains a Python program that completes all the above requirements.

🔍 What the Program Does

Modern websites that use HTTPS also use ECDSA (Elliptic Curve Digital Signature Algorithm) for authentication.
A certificate usually contains:
The named elliptic curve (like secp256r1),
But it does NOT store the full equation directly.

So this program:

✔ Connects to a website (e.g., bits-pilani.ac.in) and downloads its certificate
✔ Checks if the certificate uses Elliptic Curve cryptography
✔ Extracts the curve name (OID) from the certificate
✔ Looks up the curve parameters (p, a, b) from a local database
✔ Prints the elliptic curve equation:
y² = x³ + a*x + b  (mod p)
✔Prints the field characteristic (prime p)
✔ Works for both online certificates and local certificate files

NAME-SAMBHAV BHANDARI 
ID-2023A7PS0549P
