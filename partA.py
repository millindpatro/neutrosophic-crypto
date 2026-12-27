from gmpy2 import mpz, gcd, powmod, invert


class NeutrosophicInt:
    

    def __init__(self, a, b=0):
        self.a = mpz(a)
        self.b = mpz(b)

    def to_coords(self):
        return self.a, self.a + self.b

    @classmethod
    def from_coords(cls, u, v):
        return cls(u, v - u)

    def __add__(self, other):
        other = as_nint(other)
        return NeutrosophicInt(self.a + other.a, self.b + other.b)

    def __mul__(self, other):
        other = as_nint(other)
        u1, v1 = self.to_coords()
        u2, v2 = other.to_coords()
        return NeutrosophicInt.from_coords(u1 * u2, v1 * v2)

    def gcd(self, other):
        other = as_nint(other)
        u1, v1 = self.to_coords()
        u2, v2 = other.to_coords()
        return NeutrosophicInt.from_coords(gcd(u1, u2), gcd(v1, v2))

    def is_coprime(self, other):
        g = self.gcd(other)
        return g == NeutrosophicInt(1, 0)

    @staticmethod
    def _euler_phi(n):
        n = mpz(n)
        if n <= 0:
            raise ValueError("Euler phi is defined here for positive integers")

        result = n
        p = mpz(2)

        while p * p <= n:
            if n % p == 0:
                while n % p == 0:
                    n //= p
                result -= result // p
            p = 3 if p == 2 else p + 2

        if n > 1:
            result -= result // n

        return result

    def phi_s(self):
        u, v = self.to_coords()
        return NeutrosophicInt.from_coords(
            self._euler_phi(u),
            self._euler_phi(v)
        )

    def mod_pow(self, exponent, modulus):
        exponent = as_nint(exponent)
        modulus = as_nint(modulus)

        x1, x2 = self.to_coords()
        e1, e2 = exponent.to_coords()
        m1, m2 = modulus.to_coords()

        if m1 <= 0 or m2 <= 0:
            raise ValueError("Modulus coordinates must be positive")

        r1 = powmod(x1, e1, m1)
        r2 = powmod(x2, e2, m2)

        return NeutrosophicInt.from_coords(r1, r2)

    def mod_inverse(self, modulus):
        modulus = as_nint(modulus)

        x1, x2 = self.to_coords()
        m1, m2 = modulus.to_coords()

        if gcd(x1, m1) != 1 or gcd(x2, m2) != 1:
            raise ValueError("Neutrosophic modular inverse does not exist")

        return NeutrosophicInt.from_coords(
            invert(x1, m1),
            invert(x2, m2)
        )

    def __eq__(self, other):
        if isinstance(other, (int, mpz)):
            other = NeutrosophicInt(other, 0)
        return isinstance(other, NeutrosophicInt) and \
               self.a == other.a and self.b == other.b

    def __repr__(self):
        sign = "+" if self.b >= 0 else "-"
        return f"{int(self.a)} {sign} {abs(int(self.b))}I"


def as_nint(value):
    if isinstance(value, NeutrosophicInt):
        return value
    return NeutrosophicInt(value, 0)


def demo():
    A = NeutrosophicInt(12, 5)
    B = NeutrosophicInt(8, 3)
    M = NeutrosophicInt(11, 4)

    print("A =", A, " coordinates =", A.to_coords())
    print("B =", B, " coordinates =", B.to_coords())

    print("\n1. Addition")
    print("A + B =", A + B)

    print("\n2. Multiplication")
    print("A * B =", A * B)

    print("\n3. GCD")
    print("gcd(A, B) =", A.gcd(B))

    print("\n4. Euler's totient")
    print("phi_s(A) =", A.phi_s())

    print("\n5. Modular exponentiation")
    print("A^3 mod M =", A.mod_pow(3, M))

    print("\n6. Modular inverse")
    C = NeutrosophicInt(3, 2)
    N = NeutrosophicInt(7, 4)
    print("C =", C)
    print("N =", N)
    print("C^(-1) mod N =", C.mod_inverse(N))
    print("C * C^(-1) mod N =", (C * C.mod_inverse(N)).mod_pow(1, N))


if __name__ == "__main__":
    demo()
