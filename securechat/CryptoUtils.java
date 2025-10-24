import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.spec.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.*;

public class CryptoUtils {
    private static final SecureRandom secureRandom = new SecureRandom();
    private static final int AES_KEY_LEN = 32; // 256-bit key
    private static final int IV_LEN = 12;      // Recommended for AES-GCM
    private SecretKeySpec aesKeySpec;

    private CryptoUtils() {}

    // ===================== Diffie-Hellman Key Exchange =====================
    public static CryptoUtils performDHAsServer(DataInputStream dis, DataOutputStream dos) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        // Send server public key
        byte[] serverPub = kp.getPublic().getEncoded();
        dos.writeInt(serverPub.length);
        dos.write(serverPub);
        dos.flush();

        // Receive client public key
        int clientLen = dis.readInt();
        byte[] clientPub = new byte[clientLen];
        dis.readFully(clientPub);

        KeyFactory kf = KeyFactory.getInstance("DH");
        X509EncodedKeySpec x509 = new X509EncodedKeySpec(clientPub);
        PublicKey clientKey = kf.generatePublic(x509);

        KeyAgreement ka = KeyAgreement.getInstance("DH");
        ka.init(kp.getPrivate());
        ka.doPhase(clientKey, true);
        byte[] shared = ka.generateSecret();

        return deriveFromSharedSecret(shared);
    }

    public static CryptoUtils performDHAsClient(DataInputStream dis, DataOutputStream dos) throws Exception {
        int serverLen = dis.readInt();
        byte[] serverPub = new byte[serverLen];
        dis.readFully(serverPub);

        KeyFactory kf = KeyFactory.getInstance("DH");
        X509EncodedKeySpec x509 = new X509EncodedKeySpec(serverPub);
        PublicKey serverKey = kf.generatePublic(x509);

        DHPublicKey dhPub = (DHPublicKey) serverKey;
        DHParameterSpec dhParams = dhPub.getParams();

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH");
        kpg.initialize(dhParams);
        KeyPair kp = kpg.generateKeyPair();

        // Send client public key
        byte[] clientPub = kp.getPublic().getEncoded();
        dos.writeInt(clientPub.length);
        dos.write(clientPub);
        dos.flush();

        KeyAgreement ka = KeyAgreement.getInstance("DH");
        ka.init(kp.getPrivate());
        ka.doPhase(serverKey, true);
        byte[] shared = ka.generateSecret();

        return deriveFromSharedSecret(shared);
    }

    // ===================== Key Derivation (HKDF-SHA512) =====================
    private static CryptoUtils deriveFromSharedSecret(byte[] shared) throws Exception {
        byte[] aesKey = hkdfSha512ExtractAndExpand(null, shared, null, AES_KEY_LEN);

        // ✅ Print AES key only in decimal
        System.out.println("[CryptoUtils] AES Key (decimal): " + bytesToDecimal(aesKey));

        CryptoUtils cu = new CryptoUtils();
        cu.aesKeySpec = new SecretKeySpec(aesKey, "AES");
        Arrays.fill(aesKey, (byte)0);
        return cu;
    }

    private static byte[] hkdfSha512ExtractAndExpand(byte[] salt, byte[] ikm, byte[] info, int outLen) throws Exception {
        MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
        if (salt == null || salt.length == 0) salt = new byte[sha512.getDigestLength()];
        Mac mac = Mac.getInstance("HmacSHA512");
        mac.init(new SecretKeySpec(salt, "HmacSHA512"));
        byte[] prk = mac.doFinal(ikm);

        int hashLen = sha512.getDigestLength();
        int n = (int) Math.ceil((double) outLen / hashLen);
        if (n > 255) throw new IllegalArgumentException("Cannot expand >255 blocks");

        byte[] okm = new byte[outLen];
        byte[] t = new byte[0];
        int copied = 0;
        for (int i = 1; i <= n; i++) {
            mac.init(new SecretKeySpec(prk, "HmacSHA512"));
            mac.update(t);
            if (info != null) mac.update(info);
            mac.update((byte)i);
            t = mac.doFinal();
            int toCopy = Math.min(hashLen, outLen - copied);
            System.arraycopy(t, 0, okm, copied, toCopy);
            copied += toCopy;
        }
        Arrays.fill(prk, (byte)0);
        Arrays.fill(t, (byte)0);
        return okm;
    }

    // ===================== AES-GCM Encryption/Decryption =====================
    public byte[] encrypt(String plaintext) throws Exception {
        byte[] plainBytes = plaintext.getBytes("UTF-8");
        byte[] iv = new byte[IV_LEN];
        secureRandom.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, aesKeySpec, new GCMParameterSpec(128, iv));
        byte[] cipherText = cipher.doFinal(plainBytes);

        ByteArrayOutputStream bout = new ByteArrayOutputStream(iv.length + cipherText.length);
        bout.write(iv);
        bout.write(cipherText);
        return bout.toByteArray();
    }

    public String decrypt(byte[] payload) throws Exception {
        if (payload.length < IV_LEN + 16) throw new IllegalArgumentException("Payload too short");
        byte[] iv = Arrays.copyOfRange(payload, 0, IV_LEN);
        byte[] cipherText = Arrays.copyOfRange(payload, IV_LEN, payload.length);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, aesKeySpec, new GCMParameterSpec(128, iv));
        byte[] plain = cipher.doFinal(cipherText);
        return new String(plain, "UTF-8");
    }

    // ===================== Utility: Bytes to Decimal =====================
    /** Convert raw bytes into a single large decimal number string */
    private static String bytesToDecimal(byte[] bytes) {
        return new BigInteger(1, bytes).toString(10);
    }
}
