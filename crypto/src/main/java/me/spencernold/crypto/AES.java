package me.spencernold.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

public class AES {

    private static final SecureRandom RANDOM = new SecureRandom();

    public static byte[] encrypt(SecretKey key, byte[] bytes) throws GeneralSecurityException {
        byte[] iv = new byte[12];
        RANDOM.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] encrypted = cipher.doFinal(bytes);
        return ByteBuffer.allocate(iv.length + encrypted.length).put(iv).put(encrypted).array();
    }

    public static byte[] decrypt(SecretKey key, byte[] bytes) throws GeneralSecurityException {
        if (bytes.length < 12 + 128 / 8) throw new GeneralSecurityException("Invalid ciphertext length");
        byte[] iv = Arrays.copyOfRange(bytes, 0, 12);
        byte[] encrypted = Arrays.copyOfRange(bytes, 12, bytes.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher.doFinal(encrypted);
    }
}
