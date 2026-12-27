
Neutrosophic Integer Arithmetic and Authenticated Diffie–Hellman Key Exchange

# Part A – Neutrosophic Integer Arithmetic

## 1. Introduction

This program implements basic arithmetic and number-theoretic operations for Neutrosophic Integers of the form:

\[
a+bI,\quad \text{where } I^2=I
\]

The implementation is written in Python and uses the `gmpy2` library for efficient large-integer calculations.

The purpose of this part is to provide the mathematical operations required for the cryptographic implementation in Part B.

## 2. Representation

The program represents a Neutrosophic Integer \(a+bI\) using two coordinates:

\[
(a,\ a+b)
\]

The following functions are used:

- `to_coords()`: Converts a Neutrosophic Integer into coordinate form.
- `from_coords()`: Reconstructs the original Neutrosophic Integer from its coordinates.

This coordinate-based approach is used throughout the implementation to perform the required operations.

## 3. Operations Implemented

| Operation | Description |
|---|---|
| Addition | Adds two Neutrosophic Integers component-wise. |
| Multiplication | Converts values into coordinates, performs component-wise multiplication, and converts the result back. |
| GCD | Finds the GCD separately for both coordinates. |
| Coprimality | Checks whether the corresponding coordinate GCDs satisfy the required coprimality condition. |
| Euler's φs | Calculates Euler's totient function for both coordinates. |
| Modular Exponentiation | Calculates powers modulo a Neutrosophic modulus using the two coordinates. |
| Modular Inverse | Checks whether an inverse exists and calculates the inverse for both coordinates. |

## 4. Working and Implementation

For addition, the program directly adds the two Neutrosophic components.

For multiplication and GCD, the coordinate representation is used.

If two Neutrosophic Integers have coordinates:

\[
A=(u_1,v_1),\quad B=(u_2,v_2)
\]

Multiplication is performed component-wise:

\[
A\times B=(u_1u_2,\ v_1v_2)
\]

The resulting coordinates are then converted back into Neutrosophic form.

Euler's totient function is also calculated separately for the two coordinates.

For modular exponentiation, the base, exponent, and modulus are converted into coordinates, and `gmpy2.powmod()` is applied independently to each coordinate.

For modular inverse, the program first checks whether the required GCD conditions are satisfied and then uses `gmpy2.invert()` to calculate the inverse.

## 5. Demonstration and Verification

The program demonstrates the implemented operations using:

\[
A=12+5I
\]

\[
B=8+3I
\]

\[
M=11+4I
\]

These values are used to demonstrate:

- Addition
- Multiplication
- GCD
- Euler's totient function
- Modular exponentiation

A separate example uses:

\[
C=3+2I
\]

\[
N=7+4I
\]

to demonstrate modular inversion.

The calculated inverse is also used in a modular multiplication check to verify the result.

---

# Part B – Authenticated Diffie–Hellman Key Exchange

## 1. Introduction

Part B implements an authenticated Diffie–Hellman key exchange over the Neutrosophic ring of integers.

The objective is to establish a shared secret between Alice and Bob while preventing a Man-in-the-Middle (MITM) attacker from replacing the exchanged Diffie–Hellman public values.

Neutrosophic RSA signatures are used to authenticate the public values.

## 2. Protocol Specification

The authenticated Diffie–Hellman protocol works as follows:

1. Alice and Bob generate their Diffie–Hellman private and public values.
2. Alice signs her Diffie–Hellman public value using her Neutrosophic RSA private key.
3. Alice sends her signed public value to Bob.
4. Bob verifies Alice's signature using her trusted public key.
5. Bob signs his Diffie–Hellman public value using his Neutrosophic RSA private key.
6. Bob sends his signed public value to Alice.
7. Alice verifies Bob's signature using his trusted public key.
8. After successful verification, both parties calculate the same shared secret key.

This authentication mechanism ensures that exchanged Diffie–Hellman values originate from the intended participants.

## 3. Correctness and Intermediate-Value Verification

The implementation demonstrates important intermediate values and checks during execution.

These include:

- Generated Diffie–Hellman parameters.
- Alice's Diffie–Hellman public value.
- Bob's Diffie–Hellman public value.
- RSA public/private exponent relationship.
- Signature generation.
- Signature verification.
- Shared-secret calculation.

The final verification confirms that:

\[
K_A=K_B
\]

where:

- \(K_A\) is Alice's shared secret.
- \(K_B\) is Bob's shared secret.

The result is also compared against the direct calculation:

\[
K=g^{xy}\pmod P
\]

This confirms that both participants independently derive the same shared secret.

## 4. Security Analysis

### 4.1 The Attack Being Defended Against

In the plain (unauthenticated) Neutrosophic Diffie–Hellman exchange of Section 3.1, an on-path adversary Eve controls the communication channel and can replace Alice's value \(A_{pub}\) and Bob's value \(B_{pub}\) with values of her own.

Since a bare Diffie–Hellman value carries no identity information:

- Bob ends up sharing a key with Eve while believing it is Alice.
- Alice ends up sharing a key with Eve while believing it is Bob.

This is the classical Man-in-the-Middle (MITM) attack, unchanged in the Neutrosophic setting.

### 4.2 Why the Protocol Defeats the Attack

The protocol requires every Diffie–Hellman value to be transmitted with a Neutrosophic RSA signature from the sender's long-term private key.

The receiver verifies the signature against a public key obtained before the session through a trusted channel (Requirement 3.5(iii)).

Three properties together prevent the attack.

**(a) Eve cannot forge a valid signature.**

A signature is calculated as:

\[
sig=digest^{D_U}\bmod N_U
\]

where:

\[
D_U=E_U^{-1}\bmod \varphi_s(N_U)
\]

Recovering \(D_U\) from the public key requires factoring the coordinates of \(N_U\), based on the RSA security assumption.

At sufficiently large coordinate sizes, this is intended to be computationally infeasible for Eve.

Therefore, Eve cannot produce a valid signature under Alice's or Bob's public key without access to the corresponding private exponent.

**(b) A genuine signature cannot be replayed against a different value.**

The signed digest is computed over:

\[
(session\_id,\ sender,\ receiver,\ DH\_value)
\]

Replacing the original Diffie–Hellman value changes the digest that the receiver recomputes.

Consequently, a genuine signature from Alice or Bob will no longer match the substituted value, and verification will fail.

**(c) Verification always targets the real owner's key.**

Even if Eve signs her substituted value using her own RSA key pair, Bob verifies the signature against Alice's pre-trusted public key.

Similarly, Alice verifies Bob's signature against Bob's trusted public key.

Therefore, Eve's own signature cannot be accepted as a genuine signature from either participant.

Together, these properties ensure that a substituted Diffie–Hellman value cannot pass signature verification under the assumed RSA security and trusted-key-distribution model.

### 4.3 Step at Which the Attack Fails

| Step | Action | Outcome Under Attack |
|---|---|---|
| 1 | Alice sends \(A_{pub}=G^A\bmod P\), signed with \(D_{Alice}\). | Eve may intercept the message. No verification has occurred yet. |
| 2 | Bob verifies Alice's signature against Alice's trusted public key. | **ATTACK FAILS HERE:** A substituted or re-signed value does not verify. Bob aborts. |
| 3 | Bob sends \(B_{pub}=G^B\bmod P\), signed with \(D_{Bob}\). | Symmetric to Step 1. |
| 4 | Alice verifies Bob's signature against Bob's trusted public key. | **ATTACK FAILS HERE:** A substituted value is rejected. |
| 5 | Both compute \(K=peer\_pub^{own\_secret}\bmod P\). | Reached only after successful verification. |

The attack fails at Step 2 (Bob verifies Alice's signature) and symmetrically at Step 4 (Alice verifies Bob's signature).

These are the two points where a participant acts on received channel data.

Step 5 (shared-secret derivation) is reached only after both signature checks succeed.

Therefore, under the stated assumptions, a substituted public value cannot be silently accepted to establish a shared secret with Eve.

### 4.4 Security Assumptions

The security of the protocol depends on the following assumptions:

1. Alice's and Bob's long-term public keys are correctly pre-distributed and trusted.
2. Public-key distribution takes place through a trusted channel, as in TLS/SSH (Requirement 3.5(iii)).
3. Neither participant's private RSA exponent is compromised.
4. The underlying RSA and Diffie–Hellman mathematical assumptions hold.
5. Session identifiers and participant identities are correctly included in the signed digest.

Denial-of-service attacks are outside the scope of this implementation. Eve may still interrupt communication and cause the protocol to abort, but cannot silently substitute a public value under the stated security assumptions.

## 5. Conclusion

The authenticated Neutrosophic Diffie–Hellman protocol combines Diffie–Hellman key establishment with Neutrosophic RSA signatures.

The signatures bind the Diffie–Hellman public values to the genuine sender and session information.

As a result, an on-path attacker may intercept or modify messages, but a substituted value is rejected during signature verification before it can be used to establish the shared secret.

The successful verification of both signatures ensures that Alice and Bob can establish the same shared secret while protecting the exchange against the classical Man-in-the-Middle attack.

---

# Program Execution Output

**Important:** Insert the actual console output from the final program execution below. Copy it directly from the terminal without manually inventing or modifying any values.

```text
[Paste the actual console output of the final program run here]
```

---

# Technologies Used

- **Programming Language:** Python
- **Library:** `gmpy2`
- **Cryptographic Concepts:** Neutrosophic RSA, Diffie–Hellman Key Exchange
- **Security Concept:** Man-in-the-Middle (MITM) Attack Prevention

# Project Objectives

- Implement arithmetic operations on Neutrosophic Integers.
- Perform number-theoretic calculations using coordinate representation.
- Implement modular exponentiation and modular inversion.
- Demonstrate an authenticated Diffie–Hellman key exchange.
- Use Neutrosophic RSA signatures for public-value authentication.
- Verify the correctness of shared-secret generation.
- Analyze the protocol's resistance to MITM attacks.
