package gg.centralcorp.authguard.core;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Pure Java 8 RFC 8032 Ed25519 signature verifier with zero external dependencies.
 *
 * <p>Validates key/signature lengths, rejects non-canonical scalar {@code S >= L}, rejects
 * non-canonical encoded {@code y >= p}, rejects sign bit set when {@code x == 0}, verifies points
 * lie on the twisted Edwards curve {@code -x^2 + y^2 = 1 + d*x^2*y^2 (mod p)}, and checks the
 * exact verification equation {@code [S]B == R + [k]A} (matching libsodium strict verification).
 */
public final class Ed25519Verifier {

    // Prime field p = 2^255 - 19
    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));

    // Group order L = 2^252 + 27742317777372353535851937790883648493
    private static final BigInteger L = BigInteger.ONE.shiftLeft(252)
            .add(new BigInteger("27742317777372353535851937790883648493"));

    private static final BigInteger TWO = BigInteger.valueOf(2);
    private static final BigInteger THREE = BigInteger.valueOf(3);
    private static final BigInteger FIVE = BigInteger.valueOf(5);
    private static final BigInteger EIGHT = BigInteger.valueOf(8);

    // (p + 3) / 8 for square roots mod p (since p == 5 mod 8)
    private static final BigInteger P_PLUS_3_DIV_8 = P.add(THREE).divide(EIGHT);

    // (p - 1) / 4 for sqrt(-1) = 2^((p - 1) / 4) mod p
    private static final BigInteger SQRT_MINUS_1 = TWO.modPow(P.subtract(BigInteger.ONE).divide(BigInteger.valueOf(4)), P);

    // Curve parameter d = -121665 / 121666 mod p
    private static final BigInteger D = BigInteger.valueOf(-121665)
            .multiply(BigInteger.valueOf(121666).modInverse(P))
            .mod(P);

    private static final BigInteger TWO_D = D.multiply(TWO).mod(P);

    // Base point B
    private static final BigInteger BY = BigInteger.valueOf(4)
            .multiply(FIVE.modInverse(P))
            .mod(P);
    private static final BigInteger BX = recoverX(BY, false);
    private static final ExtendedPoint BASE_POINT = ExtendedPoint.fromAffine(BX, BY);
    private static final ExtendedPoint IDENTITY = new ExtendedPoint(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO);

    private Ed25519Verifier() {
    }

    /**
     * Verifies an Ed25519 detached signature over {@code message}.
     *
     * @param message     raw message bytes
     * @param signature64 64-byte RFC 8032 signature (R || S)
     * @param publicKey32 32-byte encoded Ed25519 public key (A)
     * @return {@code true} if and only if the signature is valid and canonical
     */
    public static boolean verify(byte[] message, byte[] signature64, byte[] publicKey32) {
        if (message == null || signature64 == null || publicKey32 == null) {
            return false;
        }
        if (signature64.length != 64 || publicKey32.length != 32) {
            return false;
        }

        byte[] rBytes = Arrays.copyOfRange(signature64, 0, 32);
        byte[] sBytes = Arrays.copyOfRange(signature64, 32, 64);

        // Reject malleable signatures with S >= L
        BigInteger s = fromLittleEndian(sBytes);
        if (s.compareTo(L) >= 0) {
            return false;
        }

        // Decode R and A strictly
        ExtendedPoint pointR = decodePoint(rBytes);
        if (pointR == null) {
            return false;
        }
        ExtendedPoint pointA = decodePoint(publicKey32);
        if (pointA == null) {
            return false;
        }

        // k = SHA-512(R || A || M) mod L
        byte[] digest = sha512(rBytes, publicKey32, message);
        BigInteger k = fromLittleEndian(digest).mod(L);

        // Exact check: [S]B == R + [k]A
        ExtendedPoint lhs = scalarMult(BASE_POINT, s);
        ExtendedPoint rhs = add(pointR, scalarMult(pointA, k));
        return lhs.equalsPoint(rhs);
    }

    private static byte[] sha512(byte[] part1, byte[] part2, byte[] part3) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            md.update(part1);
            md.update(part2);
            md.update(part3);
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 unavailable in JVM", e);
        }
    }

    private static BigInteger fromLittleEndian(byte[] bytes) {
        byte[] be = new byte[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            be[bytes.length - 1 - i] = bytes[i];
        }
        return new BigInteger(1, be);
    }

    private static ExtendedPoint decodePoint(byte[] encoded32) {
        if (encoded32 == null || encoded32.length != 32) {
            return null;
        }
        byte[] copy = Arrays.copyOf(encoded32, 32);
        boolean xSign = (copy[31] & 0x80) != 0;
        copy[31] &= 0x7F;

        BigInteger y = fromLittleEndian(copy);
        // Reject non-canonical y >= p
        if (y.compareTo(P) >= 0) {
            return null;
        }

        BigInteger x = recoverX(y, xSign);
        if (x == null) {
            return null;
        }

        ExtendedPoint pt = ExtendedPoint.fromAffine(x, y);
        if (!isOnCurve(pt.x, pt.y)) {
            return null;
        }
        return pt;
    }

    private static BigInteger recoverX(BigInteger y, boolean sign) {
        if (y.compareTo(P) >= 0) {
            return null;
        }
        BigInteger y2 = y.multiply(y).mod(P);
        // x^2 = (y^2 - 1) / (d*y^2 + 1) mod p
        BigInteger u = y2.subtract(BigInteger.ONE).mod(P);
        BigInteger v = D.multiply(y2).add(BigInteger.ONE).mod(P);
        if (v.signum() == 0) {
            return null;
        }
        BigInteger x2 = u.multiply(v.modInverse(P)).mod(P);

        if (x2.signum() == 0) {
            // Sign bit must be 0 when x == 0 (RFC 8032 §5.1.3)
            return sign ? null : BigInteger.ZERO;
        }

        BigInteger x = x2.modPow(P_PLUS_3_DIV_8, P);
        BigInteger check = x.multiply(x).mod(P);
        if (!check.equals(x2)) {
            x = x.multiply(SQRT_MINUS_1).mod(P);
            check = x.multiply(x).mod(P);
            if (!check.equals(x2)) {
                return null;
            }
        }

        boolean xLsb = x.testBit(0);
        if (xLsb != sign) {
            x = P.subtract(x);
        }
        return x;
    }

    private static boolean isOnCurve(BigInteger x, BigInteger y) {
        BigInteger x2 = x.multiply(x).mod(P);
        BigInteger y2 = y.multiply(y).mod(P);
        BigInteger lhs = y2.subtract(x2).mod(P);
        BigInteger rhs = BigInteger.ONE.add(D.multiply(x2).mod(P).multiply(y2)).mod(P);
        return lhs.equals(rhs);
    }

    /**
     * Extended twisted Edwards point addition (add-2008-hwcd-3).
     */
    private static ExtendedPoint add(ExtendedPoint p, ExtendedPoint q) {
        BigInteger a = p.y.subtract(p.x).multiply(q.y.subtract(q.x)).mod(P);
        BigInteger b = p.y.add(p.x).multiply(q.y.add(q.x)).mod(P);
        BigInteger c = p.t.multiply(TWO_D).mod(P).multiply(q.t).mod(P);
        BigInteger d = p.z.multiply(TWO).mod(P).multiply(q.z).mod(P);
        BigInteger e = b.subtract(a).mod(P);
        BigInteger f = d.subtract(c).mod(P);
        BigInteger g = d.add(c).mod(P);
        BigInteger h = b.add(a).mod(P);

        BigInteger x3 = e.multiply(f).mod(P);
        BigInteger y3 = g.multiply(h).mod(P);
        BigInteger t3 = e.multiply(h).mod(P);
        BigInteger z3 = f.multiply(g).mod(P);
        return new ExtendedPoint(x3, y3, z3, t3);
    }

    private static ExtendedPoint scalarMult(ExtendedPoint point, BigInteger scalar) {
        ExtendedPoint result = IDENTITY;
        ExtendedPoint addend = point;
        int bitLen = scalar.bitLength();
        for (int i = 0; i < bitLen; i++) {
            if (scalar.testBit(i)) {
                result = add(result, addend);
            }
            addend = add(addend, addend);
        }
        return result;
    }

    private static final class ExtendedPoint {
        final BigInteger x;
        final BigInteger y;
        final BigInteger z;
        final BigInteger t;

        ExtendedPoint(BigInteger x, BigInteger y, BigInteger z, BigInteger t) {
            this.x = x;
            this.y = y;
            this.z = z;
            this.t = t;
        }

        static ExtendedPoint fromAffine(BigInteger x, BigInteger y) {
            return new ExtendedPoint(x, y, BigInteger.ONE, x.multiply(y).mod(P));
        }

        boolean equalsPoint(ExtendedPoint other) {
            // (X1 / Z1 == X2 / Z2) && (Y1 / Z1 == Y2 / Z2)
            BigInteger lhsX = this.x.multiply(other.z).mod(P);
            BigInteger rhsX = other.x.multiply(this.z).mod(P);
            BigInteger lhsY = this.y.multiply(other.z).mod(P);
            BigInteger rhsY = other.y.multiply(this.z).mod(P);
            return lhsX.equals(rhsX) && lhsY.equals(rhsY);
        }
    }
}
