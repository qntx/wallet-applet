/*
 * Copyright 2011 Licel LLC.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.licel.jcardsim.crypto;

import javacard.framework.*;
import java.util.Arrays;
import javacard.security.CryptoException;
import javacard.security.Key;
import javacard.security.KeyBuilder;
import javacardx.crypto.Cipher;
import org.bouncycastle.crypto.BufferedBlockCipher;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.modes.SICBlockCipher;
import org.bouncycastle.crypto.paddings.ISO7816d4Padding;
import org.bouncycastle.crypto.paddings.PKCS7Padding;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.paddings.ZeroBytePadding;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

/**
 * Implementation <code>Cipher</code> with symmetric keys based
 * on BouncyCastle CryptoAPI.
 * @see Cipher
 */
public class SymmetricCipherImpl extends Cipher {

    byte algorithm;
    BufferedBlockCipher engine;
    boolean isInitialized;

    // State of the card-A read-current-key AES-CBC/NOPAD model. The raw AESEngine
    // is stateless apart from its schedule, so re-keying it preserves the CBC chain.
    private SymmetricKeyImpl readKey;
    private AESEngine readEngine;
    private boolean readEncrypt;
    private byte[] readInitialIv;
    private byte[] readChain;
    private byte[] readPending;
    private short readPendingLen;
    private byte[] readKeyBytes;
    private final byte[] readInBlock = new byte[16];
    private final byte[] readOutBlock = new byte[16];


    public SymmetricCipherImpl(byte algorithm) {
        this.algorithm = algorithm;
    }

    public void init(Key theKey, byte theMode) throws CryptoException {
        selectCipherEngine(theKey);
        if (useReadModel()) {
            initReadModel((SymmetricKeyImpl) theKey, theMode, null, (short) 0, (short) 0);
        } else {
            engine.init(theMode == MODE_ENCRYPT, ((SymmetricKeyImpl) theKey).getParameters());
        }
        isInitialized = true;
    }

    public void init(Key theKey, byte theMode, byte[] bArray, short bOff, short bLen) throws CryptoException {
        switch (algorithm) {
            case ALG_DES_ECB_NOPAD:
            case ALG_DES_ECB_ISO9797_M1:
            case ALG_DES_ECB_ISO9797_M2:
            case ALG_DES_ECB_PKCS5:
            case ALG_KOREAN_SEED_ECB_NOPAD:
                CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
                break;
            case ALG_DES_CBC_NOPAD:
            case ALG_DES_CBC_ISO9797_M1:
            case ALG_DES_CBC_ISO9797_M2:
            case ALG_DES_CBC_PKCS5:
                if (bLen != (short) 8) {
                    CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
                }
                break;
        }
        selectCipherEngine(theKey);
        // internal temporary: not charged applet transient memory (architecture section 8, patch 6)
        byte[] iv = new byte[bLen];
        Util.arrayCopyNonAtomic(bArray, bOff, iv, (short) 0, bLen);
        if (useReadModel()) {
            initReadModel((SymmetricKeyImpl) theKey, theMode, iv, (short) 0, (short) iv.length);
        } else {
            engine.init(theMode == MODE_ENCRYPT, new ParametersWithIV(((SymmetricKeyImpl) theKey).getParameters(), iv));
        }
        isInitialized = true;
    }

    public byte getAlgorithm() {
        return algorithm;
    }

    public short doFinal(byte[] inBuff, short inOffset, short inLength, byte[] outBuff, short outOffset) throws CryptoException {
        if (!isInitialized) {
            CryptoException.throwIt(CryptoException.INVALID_INIT);
        }

        if (useReadModel()) {
            return doFinalRead(inBuff, inOffset, inLength, outBuff, outOffset);
        }
        short processedBytes = (short) engine.processBytes(inBuff, inOffset, inLength, outBuff, outOffset);
        try {
            return (short) (engine.doFinal(outBuff, outOffset + processedBytes) + processedBytes);
        } catch (Exception ex) {
            CryptoException.throwIt(CryptoException.ILLEGAL_USE);
        }
        return -1;
    }

    public short update(byte[] inBuff, short inOffset, short inLength, byte[] outBuff, short outOffset) throws CryptoException {
        if (!isInitialized) {
            CryptoException.throwIt(CryptoException.INVALID_INIT);
        }
        if (useReadModel()) {
            return updateRead(inBuff, inOffset, inLength, outBuff, outOffset);
        }
        return (short) engine.processBytes(inBuff, inOffset, inLength, outBuff, outOffset);
    }

    private boolean useReadModel() {
        return algorithm == ALG_AES_BLOCK_128_CBC_NOPAD && KeySemantics.readCurrentKeys();
    }

    private void initReadModel(SymmetricKeyImpl key, byte mode, byte[] iv, short ivOff, short ivLen) {
        if (ivLen != 0 && ivLen != 16) {
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        }
        readKey = key;
        readEngine = new AESEngine();
        readEncrypt = mode == MODE_ENCRYPT;
        readInitialIv = new byte[16];
        if (ivLen != 0) {
            Util.arrayCopyNonAtomic(iv, ivOff, readInitialIv, (short) 0, (short) 16);
        }
        readChain = new byte[16];
        Util.arrayCopyNonAtomic(readInitialIv, (short) 0, readChain, (short) 0, (short) 16);
        readPending = new byte[16];
        readPendingLen = 0;
        readKeyBytes = null;
        refreshReadKey();
    }

    /** Re-reads the key object's current bytes, throwing UNINITIALIZED_KEY after clearKey. */
    private void refreshReadKey() {
        byte[] current = ((KeyParameter) readKey.getParameters()).getKey();
        if (!Arrays.equals(current, readKeyBytes)) {
            readKeyBytes = Arrays.copyOf(current, current.length);
            readEngine.init(readEncrypt, new KeyParameter(readKeyBytes));
        }
    }

    private short updateRead(byte[] inBuff, short inOffset, short inLength, byte[] outBuff, short outOffset) {
        refreshReadKey();
        return processRead(inBuff, inOffset, inLength, outBuff, outOffset);
    }

    private short doFinalRead(byte[] inBuff, short inOffset, short inLength, byte[] outBuff, short outOffset) {
        refreshReadKey();
        if ((short) ((readPendingLen + inLength) & 0x0F) != 0) {
            CryptoException.throwIt(CryptoException.ILLEGAL_USE);
        }
        short written = processRead(inBuff, inOffset, inLength, outBuff, outOffset);
        Util.arrayCopyNonAtomic(readInitialIv, (short) 0, readChain, (short) 0, (short) 16);
        readPendingLen = 0;
        return written;
    }

    /** Processes every complete block available after the pending prefix; returns written bytes. */
    private short processRead(byte[] inBuff, short inOffset, short inLength, byte[] outBuff, short outOffset) {
        short written = 0;
        short pos = inOffset;
        short left = inLength;
        if (readPendingLen != 0) {
            short take = (short) Math.min((short) (16 - readPendingLen), left);
            Util.arrayCopyNonAtomic(inBuff, pos, readPending, readPendingLen, take);
            readPendingLen += take;
            pos += take;
            left -= take;
            if (readPendingLen == 16) {
                processReadBlock(readPending, (short) 0, outBuff, outOffset);
                written += 16;
                readPendingLen = 0;
            }
        }
        while (left >= 16) {
            processReadBlock(inBuff, pos, outBuff, (short) (outOffset + written));
            written += 16;
            pos += 16;
            left -= 16;
        }
        if (left != 0) {
            Util.arrayCopyNonAtomic(inBuff, pos, readPending, (short) 0, left);
            readPendingLen = left;
        }
        return written;
    }

    private void processReadBlock(byte[] inBuff, short inOffset, byte[] outBuff, short outOffset) {
        Util.arrayCopyNonAtomic(inBuff, inOffset, readInBlock, (short) 0, (short) 16);
        if (readEncrypt) {
            for (short i = 0; i < 16; i++) {
                readInBlock[i] ^= readChain[i];
            }
            readEngine.processBlock(readInBlock, 0, readOutBlock, 0);
            Util.arrayCopyNonAtomic(readOutBlock, (short) 0, readChain, (short) 0, (short) 16);
        } else {
            readEngine.processBlock(readInBlock, 0, readOutBlock, 0);
            for (short i = 0; i < 16; i++) {
                readOutBlock[i] ^= readChain[i];
            }
            Util.arrayCopyNonAtomic(readInBlock, (short) 0, readChain, (short) 0, (short) 16);
        }
        Util.arrayCopyNonAtomic(readOutBlock, (short) 0, outBuff, outOffset, (short) 16);
    }

    private void selectCipherEngine(Key theKey) {
        if (theKey == null) {
            CryptoException.throwIt(CryptoException.UNINITIALIZED_KEY);
        }
        if (!theKey.isInitialized()) {
            CryptoException.throwIt(CryptoException.UNINITIALIZED_KEY);
        }
        if (!(theKey instanceof SymmetricKeyImpl)) {
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        }
        if( !checkKeyCompatibility(theKey)){
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        }

        SymmetricKeyImpl key = (SymmetricKeyImpl) theKey;
        switch (algorithm) {
            case ALG_DES_CBC_NOPAD:
            case ALG_AES_BLOCK_128_CBC_NOPAD:
            case ALG_KOREAN_SEED_CBC_NOPAD:
                engine = new BufferedBlockCipher(new CBCBlockCipher(key.getCipher()));
                break;
            case ALG_DES_CBC_ISO9797_M1:
                engine = new PaddedBufferedBlockCipher(new CBCBlockCipher(key.getCipher()), new ZeroBytePadding());
                break;
            case ALG_DES_CBC_ISO9797_M2:
                engine = new PaddedBufferedBlockCipher(new CBCBlockCipher(key.getCipher()), new ISO7816d4Padding());
                break;
            case ALG_DES_CBC_PKCS5:
                engine = new PaddedBufferedBlockCipher(new CBCBlockCipher(key.getCipher()), new PKCS7Padding());
                break;
            case ALG_DES_ECB_NOPAD:
            case ALG_AES_BLOCK_128_ECB_NOPAD:
            case ALG_KOREAN_SEED_ECB_NOPAD:
                engine = new BufferedBlockCipher(key.getCipher());
                break;
            case ALG_DES_ECB_ISO9797_M1:
                engine = new PaddedBufferedBlockCipher(key.getCipher(), new ZeroBytePadding());
                break;
            case ALG_DES_ECB_ISO9797_M2:
                engine = new PaddedBufferedBlockCipher(key.getCipher(), new ISO7816d4Padding());
                break;
            case ALG_DES_ECB_PKCS5:
                engine = new PaddedBufferedBlockCipher(key.getCipher(), new PKCS7Padding());
                break;
            case ALG_AES_CBC_ISO9797_M2:
                engine = new PaddedBufferedBlockCipher(new CBCBlockCipher(key.getCipher()), new ISO7816d4Padding());
                break;
            case ALG_AES_CTR:
                engine = new BufferedBlockCipher(new SICBlockCipher(key.getCipher()));
                break;
            default:
                CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
                break;
        }
    }

    private boolean checkKeyCompatibility(Key theKey){
        switch(theKey.getType()){
            case KeyBuilder.TYPE_DES:
            case KeyBuilder.TYPE_DES_TRANSIENT_RESET:
            case KeyBuilder.TYPE_DES_TRANSIENT_DESELECT:
                if( (algorithm == Cipher.ALG_DES_CBC_NOPAD) ||
                    (algorithm == Cipher.ALG_DES_CBC_ISO9797_M1) ||
                    (algorithm == Cipher.ALG_DES_CBC_ISO9797_M2) ||
                    (algorithm == Cipher.ALG_DES_CBC_PKCS5) ||
                    (algorithm == Cipher.ALG_DES_ECB_NOPAD) ||
                    (algorithm == Cipher.ALG_DES_ECB_ISO9797_M1) ||
                    (algorithm == Cipher.ALG_DES_ECB_ISO9797_M2) ||
                    (algorithm == Cipher.ALG_DES_ECB_PKCS5))
                    return true;
                break;

            case KeyBuilder.TYPE_AES:
            case KeyBuilder.TYPE_AES_TRANSIENT_RESET:
            case KeyBuilder.TYPE_AES_TRANSIENT_DESELECT:
                if( (algorithm == Cipher.ALG_AES_CTR) ||
                    (algorithm == Cipher.ALG_AES_BLOCK_128_CBC_NOPAD) ||
                    (algorithm == Cipher.ALG_AES_BLOCK_128_ECB_NOPAD) ||
                    (algorithm == Cipher.ALG_AES_CBC_ISO9797_M1) ||
                    (algorithm == Cipher.ALG_AES_CBC_ISO9797_M2) ||
                    (algorithm == Cipher.ALG_AES_CBC_PKCS5) ||
                    (algorithm == Cipher.ALG_AES_ECB_ISO9797_M1) ||
                    (algorithm == Cipher.ALG_AES_ECB_ISO9797_M2) ||
                    (algorithm == Cipher.ALG_AES_ECB_PKCS5))
                    return true;
                break;


            case KeyBuilder.TYPE_KOREAN_SEED:
            case KeyBuilder.TYPE_KOREAN_SEED_TRANSIENT_RESET:
            case KeyBuilder.TYPE_KOREAN_SEED_TRANSIENT_DESELECT:
                if( (algorithm == Cipher.ALG_KOREAN_SEED_CBC_NOPAD) ||
                    (algorithm == Cipher.ALG_KOREAN_SEED_ECB_NOPAD) )
                    return true;
                break;
        }

        return false;

    }

    public byte getPaddingAlgorithm() {
        throw new UnsupportedOperationException("Not supported yet.");
    }
    public byte getCipherAlgorithm() {
        throw new UnsupportedOperationException("Not supported yet.");
    }
}
