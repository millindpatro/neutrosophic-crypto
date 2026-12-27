from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

import gmpy2
from gmpy2 import mpz

from part1 import NeutrosophicInt


RAND = gmpy2.random_state(int.from_bytes(os.urandom(32), "big"))



def n_gcd(A, B):
    u1, v1 = A.to_coords()
    u2, v2 = B.to_coords()
    return NeutrosophicInt.from_coords(
        gmpy2.gcd(u1, u2),
        gmpy2.gcd(v1, v2)
    )


def n_coprime(A, B):
    return n_gcd(A, B) == NeutrosophicInt(1, 0)


def n_modpow(X, E, M):
    return X.mod_pow(E, M)


def n_modinv(X, M):
    return X.mod_inverse(M)



def is_prime(n):
    return bool(gmpy2.is_prime(mpz(n), 40))


def random_prime(bits):
    while True:
        n = mpz(gmpy2.mpz_urandomb(RAND, bits))
        n |= mpz(1) << (bits - 1)
        n |= 1
        if is_prime(n):
            return n


def safe_prime(bits):
    while True:
        q = random_prime(bits - 1)
        p = 2 * q + 1
        if is_prime(p):
            return p


def primitive_root_safe_prime(p):
    """
    For p = 2q+1 with q prime, an element g satisfying
        g^2 != 1 (mod p)
        g^q != 1 (mod p)
    has order p-1.
    """
    q = (p - 1) // 2

    for g in range(2, 1000):
        g = mpz(g)
        if gmpy2.powmod(g, 2, p) != 1 and \
           gmpy2.powmod(g, q, p) != 1:
            return g

    raise RuntimeError("Could not find primitive root")



@dataclass
class DHParams:
    P: NeutrosophicInt
    G: NeutrosophicInt
    order: tuple


def generate_dh_params(bits=128):
    p1 = safe_prime(bits)
    p2 = safe_prime(bits)

    while p2 == p1:
        p2 = safe_prime(bits)

    # P = (p1, p2) in coordinate representation.
    P = NeutrosophicInt.from_coords(p1, p2)

    g1 = primitive_root_safe_prime(p1)
    g2 = primitive_root_safe_prime(p2)
    G = NeutrosophicInt.from_coords(g1, g2)

    return DHParams(
        P=P,
        G=G,
        order=(p1 - 1, p2 - 1)
    )



@dataclass
class NRSAPublicKey:
    N: NeutrosophicInt
    E: NeutrosophicInt
    owner: str


@dataclass
class NRSAKeyPair:
    public: NRSAPublicKey
    D: NeutrosophicInt
    phi_N: NeutrosophicInt


def rsa_keygen(bits=128, owner="", e=65537):
    """
    Coordinate form of Neutrosophic RSA.

    Generate:
        N1 = p1*q1
        N2 = p2*q2

    and choose:
        E = (e,e)

    with gcd(e, phi(N1)) = gcd(e, phi(N2)) = 1.
    """
    p1 = random_prime(bits)
    p2 = random_prime(bits)

    q1 = random_prime(bits)
    q2 = random_prime(bits)

    while q1 == p1:
        q1 = random_prime(bits)
    while q2 == p2:
        q2 = random_prime(bits)

    n1 = p1 * q1
    n2 = p2 * q2

    phi1 = (p1 - 1) * (q1 - 1)
    phi2 = (p2 - 1) * (q2 - 1)

    # E = e + 0I has coordinates (e,e).
    # Choose another odd e if 65537 is not coprime.
    E = mpz(e)
    while gmpy2.gcd(E, phi1) != 1 or gmpy2.gcd(E, phi2) != 1:
        E += 2

    D1 = gmpy2.invert(E, phi1)
    D2 = gmpy2.invert(E, phi2)

    N = NeutrosophicInt.from_coords(n1, n2)
    E_N = NeutrosophicInt.from_coords(E, E)
    D_N = NeutrosophicInt.from_coords(D1, D2)
    phi_N = NeutrosophicInt.from_coords(phi1, phi2)

    return NRSAKeyPair(
        public=NRSAPublicKey(N, E_N, owner),
        D=D_N,
        phi_N=phi_N
    )


def digest_coordinates(message, N):
    n1, n2 = N.to_coords()

    h1 = int.from_bytes(
        hashlib.sha256(b"NRSA-1|" + message).digest(), "big"
    ) % int(n1)

    h2 = int.from_bytes(
        hashlib.sha256(b"NRSA-2|" + message).digest(), "big"
    ) % int(n2)

    return h1, h2


def rsa_sign(message, keys):
    h1, h2 = digest_coordinates(message, keys.public.N)
    digest = NeutrosophicInt.from_coords(h1, h2)
    return n_modpow(digest, keys.D, keys.public.N)


def rsa_verify(message, signature, public_key):
    h1, h2 = digest_coordinates(message, public_key.N)

    recovered = n_modpow(
        signature,
        public_key.E,
        public_key.N
    )

    return recovered.to_coords() == (h1, h2)



def encode_dh_message(session_id, sender, receiver, dh_public):
    """
    Bind the signature to:
      - session identifier
      - sender identity
      - receiver identity
      - exact DH public value
    """
    return (
        f"{session_id}|{sender}|{receiver}|"
        f"{int(dh_public.a)}|{int(dh_public.b)}"
    ).encode()


@dataclass
class Party:
    name: str
    rsa_keys: NRSAKeyPair
    dh_secret: NeutrosophicInt | None = None
    dh_public: NeutrosophicInt | None = None

    def create_dh_message(self, params, session_id, peer_name):
        order1, order2 = params.order

        # Independent random exponents in the two coordinate groups.
        x1 = mpz(int.from_bytes(os.urandom(32), "big")) % (order1 - 1) + 1
        x2 = mpz(int.from_bytes(os.urandom(32), "big")) % (order2 - 1) + 1

        self.dh_secret = NeutrosophicInt.from_coords(
            x1, x2
        )

        self.dh_public = n_modpow(
            params.G,
            self.dh_secret,
            params.P
        )

        msg = encode_dh_message(
            session_id,
            self.name,
            peer_name,
            self.dh_public
        )

        signature = rsa_sign(msg, self.rsa_keys)

        return self.dh_public, signature

    def verify_peer(self, session_id, sender, receiver,
                    peer_public, signature, trusted_key):
        msg = encode_dh_message(
            session_id,
            sender,
            receiver,
            peer_public
        )

        return rsa_verify(msg, signature, trusted_key)

    def shared_secret(self, peer_public, params):
        return n_modpow(
            peer_public,
            self.dh_secret,
            params.P
        )


def derive_session_key(shared_secret):
    data = (
        f"{int(shared_secret.a)}|{int(shared_secret.b)}"
    ).encode()

    return hashlib.sha256(data).digest()


class ProtocolAborted(Exception):
    pass


def authenticated_dh(alice, bob, params, session_id):
    # 1. Alice -> Bob
    A, sig_A = alice.create_dh_message(
        params, session_id, bob.name
    )

    if not bob.verify_peer(
        session_id,
        alice.name,
        bob.name,
        A,
        sig_A,
        alice.rsa_keys.public
    ):
        raise ProtocolAborted(
            "Bob rejected Alice's authenticated DH value."
        )

   
    B, sig_B = bob.create_dh_message(
        params, session_id, alice.name
    )

    if not alice.verify_peer(
        session_id,
        bob.name,
        alice.name,
        B,
        sig_B,
        bob.rsa_keys.public
    ):
        raise ProtocolAborted(
            "Alice rejected Bob's authenticated DH value."
        )

    
    K_A = alice.shared_secret(B, params)
    K_B = bob.shared_secret(A, params)

    if K_A != K_B:
        raise ProtocolAborted(
            "Key agreement failed."
        )

    return A, sig_A, B, sig_B, K_A, K_B




def correctness_tests(params, alice, bob,
                      A, sig_A, B, sig_B, K_A, K_B):
    p1, p2 = params.P.to_coords()
    g1, g2 = params.G.to_coords()

    print("\n CORRECTNESS TESTS ")

    # DH public values
    ax1, ax2 = alice.dh_secret.to_coords()
    bx1, bx2 = bob.dh_secret.to_coords()

    A_check = (
        gmpy2.powmod(g1, ax1, p1),
        gmpy2.powmod(g2, ax2, p2)
    )

    B_check = (
        gmpy2.powmod(g1, bx1, p1),
        gmpy2.powmod(g2, bx2, p2)
    )

    assert A_check == A.to_coords()
    assert B_check == B.to_coords()
    print("[PASS] Alice and Bob public DH values recompute correctly.")

    # RSA relation
    for party in (alice, bob):
        e1, e2 = party.rsa_keys.public.E.to_coords()
        d1, d2 = party.rsa_keys.D.to_coords()
        f1, f2 = party.rsa_keys.phi_N.to_coords()

        assert (e1 * d1) % f1 == 1
        assert (e2 * d2) % f2 == 1

    print("[PASS] RSA E*D = 1 modulo both phi coordinates.")

    
    msg_A = encode_dh_message(
        "assignment-demo", "Alice", "Bob", A
    )

    msg_B = encode_dh_message(
        "assignment-demo", "Bob", "Alice", B
    )

    assert rsa_verify(
        msg_A, sig_A, alice.rsa_keys.public
    )
    assert rsa_verify(
        msg_B, sig_B, bob.rsa_keys.public
    )

    print("[PASS] Both RSA signatures verify.")

    # Shared key equality
    assert K_A == K_B

   
    expected = (
        gmpy2.powmod(g1, ax1 * bx1, p1),
        gmpy2.powmod(g2, ax2 * bx2, p2)
    )

    assert K_A.to_coords() == expected

    print("[PASS] Alice and Bob derive the same shared secret.")
    print("[PASS] Shared secret equals g^(xy) in both coordinates.")




def demonstrate_mitm_resistance(params, alice, bob):
    print("\n MITM ATTACK DEMONSTRATION ")

    session_id = "mitm-demo"

    # Alice creates a valid signed value.
    A, sig_A = alice.create_dh_message(
        params, session_id, bob.name
    )

    # Attacker changes Alice's public DH value.
    attacker_value = NeutrosophicInt(
        A.a + 1,
        A.b
    )

    accepted = bob.verify_peer(
        session_id,
        alice.name,
        bob.name,
        attacker_value,
        sig_A,
        alice.rsa_keys.public
    )

    print("Attacker modified Alice's DH public value.")
    print("Bob accepts modified value:", accepted)

    assert accepted is False
    print("[PASS] MITM modification is detected.")


    accepted_identity_change = bob.verify_peer(
        session_id,
        "Mallory",
        bob.name,
        A,
        sig_A,
        alice.rsa_keys.public
    )

    print("Attacker changes sender identity:", accepted_identity_change)
    assert accepted_identity_change is False
    print("[PASS] Sender identity is authenticated.")


def main():
    print("Authenticated Neutrosophic Diffie-Hellman")
    print("using Neutrosophic RSA signatures\n")

   
    params = generate_dh_params(bits=256)

    alice_keys = rsa_keygen(bits=256, owner="Alice")
    bob_keys = rsa_keygen(bits=256, owner="Bob")

    alice = Party("Alice", alice_keys)
    bob = Party("Bob", bob_keys)

    session_id = "assignment-demo"

    A, sig_A, B, sig_B, K_A, K_B = authenticated_dh(
        alice,
        bob,
        params,
        session_id
    )

    print("P coordinates:", params.P.to_coords())
    print("G coordinates:", params.G.to_coords())
    print("Alice public value:", A)
    print("Bob public value:", B)
    print("Shared secret:", K_A)

    session_key = derive_session_key(K_A)
    print("Derived SHA-256 session key:", session_key.hex())

    correctness_tests(
        params,
        alice,
        bob,
        A,
        sig_A,
        B,
        sig_B,
        K_A,
        K_B
    )

    demonstrate_mitm_resistance(
        params,
        alice,
        bob
    )



if __name__ == "__main__":
    main()
