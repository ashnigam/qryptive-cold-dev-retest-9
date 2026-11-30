package com.acme.shop;
import javax.crypto.Cipher;
public class LegacyCrypto {
    public Cipher triple() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }
    public Cipher aes() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
