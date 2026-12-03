// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.security.ECPrivateKey;
import javacard.security.KeyPair;

/**
 * The qntx card wallet applet (protocol.md §2, §6, §9.1). Constructs the object graph once — {@code
 * Mem, State, ModArith, Secp256k1, Wei25519, Identity, Session, Derivation, Wallet} — and
 * dispatches the outer commands of §9.1 and, inside a session record, the inner commands of §9.2.
 */
public final class WalletApplet extends Applet {
    private final Mem mem;
    private final State state;
    private final ModArith modArith;
    private final Secp256k1 secp;
    private final Wei25519 wei;
    private final Identity identity;
    private final Session session;
    private final Derivation derivation;
    private final Ecdsa ecdsa;
    private final Bip340 bip340;
    private final Ed25519 ed25519;
    private final Wallet wallet;
    private final Transfer transfer;

    private WalletApplet(byte[] bArray, short bOffset) {
        Const.init();
        mem = new Mem();
        state = new State();
        modArith = new ModArith(mem);
        secp = new Secp256k1(mem, modArith);
        wei = new Wei25519(mem);
        identity = new Identity(mem, state, secp);
        session = new Session(mem, state, secp, identity);
        identity.bind(session);
        derivation = new Derivation(mem, state, session, secp, wei, modArith);
        ecdsa = new Ecdsa(mem, session, derivation, secp);
        bip340 = new Bip340(mem, session, derivation, secp, modArith);
        ed25519 = new Ed25519(mem, state, session, derivation, wei, modArith, identity);
        // §4.2/§4.3: the link key pair of §11, owned by Transfer; Wallet only
        // overwrites its private half inside its own transactions
        KeyPair link = Transfer.newLinkKey();
        wallet =
                new Wallet(
                        mem,
                        state,
                        session,
                        identity,
                        derivation,
                        secp,
                        (ECPrivateKey) link.getPrivate());
        transfer = new Transfer(mem, state, session, identity, secp, derivation, wallet, link);
        register(bArray, (short) (bOffset + 1), bArray[bOffset]);
    }

    /** GlobalPlatform install entry; the instance AID is taken from the install data. */
    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new WalletApplet(bArray, bOffset);
    }

    /** SELECT of the wallet applet tears down any session (§6, §8.5); it writes nothing. */
    public boolean select() {
        session.teardown();
        // a transient EC key's domain parameters die with the selection epoch like the
        // transient arrays (§8.5), so they are re-loaded on every selection before any
        // signing path can run; the writes land on transient objects only, keeping
        // select() free of persistent writes
        secp.loadEphDomain();
        wei.loadDomain();
        return true;
    }

    /**
     * The §8.5 teardown, run again as defence in depth: the NDEF applet shares this context, so
     * selecting it does not clear {@code CLEAR_ON_DESELECT} memory. No persistent write — the
     * teardown touches transient objects only — and nothing relies on the call being made (a loss
     * of the field calls nothing).
     */
    public void deselect() {
        session.teardown();
    }

    /**
     * Outer dispatch in the order of protocol.md §9.1. Handlers write their response at buffer
     * offset 0 and return its length; scratch is wiped before every response or error so no command
     * residue leaves the card (§8.1, §16.3 item 3). An exceptional exit also wipes the whole APDU
     * buffer: an exception escaping {@link #session} — e.g. from {@link Session#wrap} — would
     * otherwise leave the decrypted inner command (CREATE {@code P1 = 0x01}'s seed, IMPORT {@code
     * P1 = 0x01}'s payload) at {@code OFFSET_CDATA}, and a status-word-only answer needs no buffer
     * content (§16.3 item 3).
     */
    public void process(APDU apdu) {
        if (selectingApplet()) {
            // §16.2 item 14: the selection path is a SELECT or a fault — a forced selectingApplet
            // on any other APDU must not return the empty 9000 the JCRE answers a bare return
            byte[] hdr = apdu.getBuffer();
            if (hdr[ISO7816.OFFSET_CLA] != 0x00 || hdr[ISO7816.OFFSET_INS] != (byte) 0xA4) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            return;
        }
        short len;
        session.takeOuterLen();
        try {
            len = dispatch(apdu);
        } catch (ISOException e) {
            wipeBuffer(apdu);
            mem.wipeScratch();
            if (e.getReason() == Const.SW_FAULT) {
                session.teardown();
            }
            throw e;
        } catch (Exception e) {
            // §16.3 item 4: unexpected exceptions map to 6F00, reason codes never escape
            wipeBuffer(apdu);
            mem.wipeScratch();
            session.teardown();
            ISOException.throwIt(Const.SW_FAULT);
            return;
        }
        mem.wipeScratch();
        // §16.2 item 14: every outer handler commits its response length encoded with OUT_MARK
        // from inside the handler — OPEN in Session.open, the response record in wrapBuffer,
        // GET_IDENTITY and PERSONALIZE in theirs — independent of the dispatcher's return value;
        // the response has overwritten the INS byte, so the header cannot be re-read here. A
        // skipped dispatch or a skipped commit leaves the cleared or a stale word, neither of
        // which matches len ^ OUT_MARK
        short committed = session.takeOuterLen();
        if (committed != (short) (len ^ Const.OUT_MARK)) {
            wipeBuffer(apdu);
            session.teardown();
            ISOException.throwIt(Const.SW_FAULT);
        }
        // §17 G6: the bytes past the response are wiped before the platform boundary — a
        // lengthened send then emits zeros and a shifted or shortened one a contiguous window
        // of the correct response, never another byte (the send itself is the platform's)
        byte[] outBuf = apdu.getBuffer();
        short fWipe = Bytes.fletcher16(outBuf, (short) 0, len);
        Bytes.wipe(outBuf, len, (short) (outBuf.length - len));
        if (Bytes.fletcher16(outBuf, (short) 0, len) != fWipe) {
            // §17 G6: a faulted wipe argument must not carry response bytes away — the
            // checksum is over the response the handler committed, recomputed after the wipe
            wipeBuffer(apdu);
            session.teardown();
            ISOException.throwIt(Const.SW_FAULT);
        }
        apdu.setOutgoingAndSend((short) 0, len);
    }

    /**
     * Wipes the whole APDU buffer on an exceptional exit (§16.3 item 3): an error answer is a
     * status word only, so no response content is lost.
     */
    private static void wipeBuffer(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        Bytes.wipe(buf, (short) 0, (short) buf.length);
    }

    /** The §9.1 outer table: CLA, the §4.3 init gate, reception, then the INS row's checks. */
    private short dispatch(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        if (buf[ISO7816.OFFSET_CLA] != Const.CLA) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        // the initialisation gate of §4.3/§9.1, before reception and the INS switch: a card
        // whose bounded install steps have not all run answers only GET_IDENTITY, which
        // performs exactly one step. init is a coded value read twice like life (§16.2
        // item 1): a step index on the first read and INIT_DONE on the second — or any
        // non-member value — is a detected fault.
        short init = state.init();
        if (init == Const.INIT_DONE) {
            if (state.init() != Const.INIT_DONE) {
                ISOException.throwIt(Const.SW_FAULT);
            }
        } else {
            if (init < 0 || init >= Const.INIT_STEPS) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            if (buf[ISO7816.OFFSET_INS] != Const.INS_GET_IDENTITY) {
                ISOException.throwIt(Const.SW_NOT_INITIALISED);
            }
            if (state.init() == Const.INIT_DONE) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            runInitStep(init);
            if (state.init() != Const.INIT_DONE) {
                ISOException.throwIt(Const.SW_NOT_INITIALISED);
            }
        }
        short lc = receiveAll(apdu);
        short len;
        switch (buf[ISO7816.OFFSET_INS]) {
            case Const.INS_GET_IDENTITY:
                len = identity.getIdentity(apdu, lc);
                break;
            case Const.INS_PERSONALIZE:
                len = identity.personalize(apdu, lc);
                break;
            case Const.INS_OPEN:
                len = session.open(apdu, lc);
                break;
            case Const.INS_SESSION:
                len = session(apdu, lc);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
                return 0;
        }
        return len;
    }

    /**
     * One initialisation step of the §4.3 table — the class owning the objects does the work;
     * {@code init} advances by one atomic write only after the step completed, so a torn step is
     * repeated whole (every step is idempotent). Outside any transaction.
     */
    private void runInitStep(short i) {
        switch (i) {
            case 0:
                identity.initDomains();
                break;
            case 1:
                transfer.initDomains();
                break;
            case 2:
                ecdsa.initDomains();
                break;
            case 3:
                modArith.initKeys();
                break;
            case 4:
                identity.initKeys();
                break;
            case 5:
                transfer.initLink();
                break;
            default:
                wallet.initState();
                break;
        }
        state.setInit(i == (short) (Const.INIT_STEPS - 1) ? Const.INIT_DONE : (short) (i + 1));
    }

    /**
     * The SESSION path (§8.3–8.4): {@code unwrap} throws the outer status on record failures; the
     * inner result (a status word plus optional data at buffer offset 0) is wrapped into a response
     * record with outer {@code 9000}.
     */
    private short session(APDU apdu, short lc) {
        byte[] buf = apdu.getBuffer();
        session.clearRx();
        short plain = session.unwrap(apdu, lc);
        // the use gate of §16.2 item 10, evaluated once before the plaintext is inspected and
        // again immediately before dispatch: a skipped or short-circuited unwrap leaves no coded
        // authentication word/length pair, and no response record is produced for the raw bytes
        if (session.rxAuth() != Const.RECORD_OK || session.rxLen() != plain) {
            // process() tears the session down on every SW_FAULT (§8.5); an inner teardown
            // here would only clear the rx words before the throw and make the two gates
            // indistinguishable
            ISOException.throwIt(Const.SW_FAULT);
        }
        short dataLen = 0;
        short sw = ISO7816.SW_NO_ERROR;
        if (session.rxAuth() != Const.RECORD_OK || session.rxLen() != plain) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.armDispatch();
        try {
            if (plain < 3) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            dataLen = inner(buf, plain);
        } catch (ISOException e) {
            sw = e.getReason();
        } catch (Exception e) {
            sw = Const.SW_FAULT;
        }
        // §16.1 item 2: a still-open transaction after dispatch is a detected fault (a skipped
        // commit); no response data is sent while a transaction is open
        if (JCSystem.getTransactionDepth() != 0) {
            JCSystem.abortTransaction();
            sw = Const.SW_FAULT;
            dataLen = 0;
        }
        // §16.2 item 10: a successful response is wrapped only when inner dispatch ran to its
        // finally — a skipped or short-circuited invoke leaves the completion word non-member.
        // Evaluated twice so one skipped comparison cannot wrap the stale plaintext as a success
        if (sw == ISO7816.SW_NO_ERROR && session.dispatchState() != Const.DISPATCH_DONE) {
            sw = Const.SW_FAULT;
            dataLen = 0;
        }
        if (sw == ISO7816.SW_NO_ERROR && session.dispatchState() != Const.DISPATCH_DONE) {
            sw = Const.SW_FAULT;
            dataLen = 0;
        }
        // §16.2 item 10: the response-length check of the dispatcher is evaluated a second time
        // at the point of use, from the dispatch record — a faulted dispatch return value cannot
        // shorten or stretch the successful plaintext the wrap then encrypts
        short expected = 0;
        if (sw == ISO7816.SW_NO_ERROR) {
            short recorded = session.dispatchCommand();
            expected = expectedOutputLen((byte) (recorded >>> 8), (byte) recorded);
            if (dataLen != expected) {
                sw = Const.SW_FAULT;
                dataLen = 0;
            }
        }
        short len = session.wrap(apdu, dataLen, sw, expected);
        session.afterResponse(sw);
        return len;
    }

    /**
     * Inner dispatch (§9.2): pending states first, then the §9.2 checking order — INS known, life
     * gate, {@code P1}/{@code P2}, length, verified gate — then the handler, whose response goes to
     * buffer offset 0. Returns the response length.
     */
    private short inner(byte[] buf, short plain) {
        byte ins = buf[ISO7816.OFFSET_CDATA];
        byte p1 = buf[(short) (ISO7816.OFFSET_CDATA + 1)];
        byte p2 = buf[(short) (ISO7816.OFFSET_CDATA + 2)];
        // §17 G4: each header byte is loaded twice and compared before the dispatch record
        // is written — a flipped single load must not execute another command than the one sent
        if (ins != buf[ISO7816.OFFSET_CDATA]
                || p1 != buf[(short) (ISO7816.OFFSET_CDATA + 1)]
                || p2 != buf[(short) (ISO7816.OFFSET_CDATA + 2)]) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        short pending = session.beginDispatch(ins, p1);
        short sw = ISO7816.SW_NO_ERROR;
        try {
            short row = -1;
            for (short i = 0; i < Const.INNER_INS.length; i++) {
                if (Const.INNER_INS[i] == ins) {
                    row = i;
                }
            }
            if (row < 0) {
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
            short life = state.life();
            short bit =
                    life == Const.LIFE_BLANK
                            ? Const.LIFE_BIT_BLANK
                            : life == Const.LIFE_LOADED ? Const.LIFE_BIT_LOADED : (short) 0;
            if ((short) (Const.INNER_LIFE[row] & bit) == 0) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            if (p2 != 0 || (short) (p1 & 0xFF) > Const.INNER_P1_MAX[row]) {
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
            short dataOff = (short) (ISO7816.OFFSET_CDATA + 3);
            short dataLen = (short) (plain - 3);
            checkLength(ins, p1, buf, dataOff, dataLen);
            if (Const.INNER_VERIFIED[row] != 0 && session.verified() != Const.VERIFIED_YES) {
                ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
            }
            short out = 0;
            switch (ins) {
                case Const.INS_STATUS:
                    expect(Const.INS_STATUS, (byte) -1);
                    out = wallet.status(buf, (short) 0);
                    break;
                case Const.INS_CREATE:
                    expect(Const.INS_CREATE, (byte) -1);
                    out = wallet.create(buf, p1, dataOff, dataLen);
                    break;
                case Const.INS_VERIFY:
                    expect(Const.INS_VERIFY, (byte) -1);
                    out = wallet.verify(buf, dataOff);
                    break;
                case Const.INS_CHANGE:
                    expect(Const.INS_CHANGE, (byte) -1);
                    wallet.change(buf, dataOff);
                    break;
                case Const.INS_ERASE:
                    expect(Const.INS_ERASE, (byte) -1);
                    wallet.erase();
                    break;
                case Const.INS_WAIT:
                    expect(Const.INS_WAIT, (byte) -1);
                    wallet.waitUnit();
                    break;
                case Const.INS_PUBLIC_KEY:
                    expect(Const.INS_PUBLIC_KEY, (byte) -1);
                    out = derivation.publicKey(buf, p1, dataOff, dataLen);
                    break;
                case Const.INS_SIGN_ECDSA:
                    expect(Const.INS_SIGN_ECDSA, (byte) -1);
                    out = ecdsa.sign(buf, dataOff);
                    break;
                case Const.INS_SIGN_BIP340:
                    expect(Const.INS_SIGN_BIP340, (byte) -1);
                    out = bip340.sign(buf, dataOff);
                    break;
                case Const.INS_OFFER:
                    expect(Const.INS_OFFER, (byte) -1);
                    out = transfer.offer(buf);
                    break;
                case Const.INS_EXPORT:
                    expect(Const.INS_EXPORT, (byte) -1);
                    if (p1 == 0) {
                        expect(Const.INS_EXPORT, (byte) 0);
                        out = transfer.export0(buf, dataOff);
                    } else {
                        expect(Const.INS_EXPORT, (byte) 1);
                        out = transfer.export1(buf, dataOff);
                    }
                    break;
                case Const.INS_IMPORT:
                    expect(Const.INS_IMPORT, (byte) -1);
                    if (p1 == 0) {
                        expect(Const.INS_IMPORT, (byte) 0);
                        out = transfer.import0(buf, dataOff);
                    } else {
                        expect(Const.INS_IMPORT, (byte) 1);
                        out = transfer.import1(buf, dataOff, dataLen);
                    }
                    break;
                case Const.INS_SIGN_ED25519:
                    expect(Const.INS_SIGN_ED25519, (byte) -1);
                    // §9.11 streams the message; checkLength already bounded dataLen per P1
                    if (p1 == 0) {
                        expect(Const.INS_SIGN_ED25519, (byte) 0);
                        out = ed25519.begin(buf, dataOff);
                    } else if (p1 == 1) {
                        expect(Const.INS_SIGN_ED25519, (byte) 1);
                        out = ed25519.update(buf, dataOff, dataLen);
                    } else {
                        expect(Const.INS_SIGN_ED25519, (byte) 2);
                        out = ed25519.finish(buf, dataOff, dataLen);
                    }
                    break;
                default:
                    // a selector value matching no case is a detected fault, not an empty 9000
                    ISOException.throwIt(Const.SW_FAULT);
                    break;
            }
            checkOutput(ins, p1, buf, out);
            return out;
        } catch (ISOException e) {
            sw = e.getReason();
            throw e;
        } catch (Exception e) {
            sw = Const.SW_FAULT;
            throw e;
        } finally {
            session.endDispatch(pending, ins, p1, sw);
        }
    }

    /**
     * The central output check of §16.2 item 10: after the handler has assembled the plaintext
     * response and before the record layer encrypts it, independently derive the response length
     * and run the rows whose second instance does not depend on overwritten command data. Signing
     * and PUBLIC_KEY perform their byte-for-byte second instances inside their handlers; here they
     * receive the length check only.
     */
    private void checkOutput(byte ins, byte p1, byte[] buf, short len) {
        short recorded = session.dispatchCommand();
        short local = (short) ((short) ((short) (ins & 0xFF) << 8) | (short) (p1 & 0xFF));
        if (recorded != local) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        byte rins = (byte) (recorded >>> 8);
        byte rp1 = (byte) recorded;
        // §16.2 item 14: the handler must have run to its last statement — a skipped or
        // bypassed handler, a skipped completion write or a wrong branch leaves the armed or a
        // stale value in the completion word
        if (session.effect() != (short) (Const.EFFECT_DONE ^ (short) (rins & 0xFF))) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (len != expectedOutputLen(rins, rp1)) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        switch (rins) {
            case Const.INS_STATUS:
                wallet.checkStatus(buf);
                return;
            case Const.INS_OFFER:
                transfer.checkOffer(buf);
                return;
            default:
                return;
        }
    }

    /**
     * The handler a dispatch branch is about to run must be the command the dispatch record names
     * (§16.2 item 14): a single fault on the switch selector or a {@code P1} branch otherwise runs
     * another handler whose response has the same length — OFFER for EXPORT {@code P1 = 0x00}.
     * {@code p1} is {@code -1} where the branch does not depend on it.
     */
    private void expect(byte ins, byte p1) {
        short recorded = session.dispatchCommand();
        if ((byte) (recorded >>> 8) != ins) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (p1 != (byte) -1 && (byte) recorded != p1) {
            ISOException.throwIt(Const.SW_FAULT);
        }
    }

    /** The response length of §9.2, re-derived from the command words and committed state. */
    private short expectedOutputLen(byte ins, byte p1) {
        switch (ins) {
            case Const.INS_STATUS:
                return 2;
            case Const.INS_CREATE:
            case Const.INS_VERIFY:
                return walletInfoLen();
            case Const.INS_CHANGE:
            case Const.INS_ERASE:
            case Const.INS_WAIT:
                return 0;
            case Const.INS_PUBLIC_KEY:
                return p1 == 0 ? (short) (Const.COMPRESSED_LEN + Const.HASH_LEN) : (short) 64;
            case Const.INS_SIGN_ECDSA:
            case Const.INS_SIGN_BIP340:
                return 64;
            case Const.INS_SIGN_ED25519:
                if (p1 == 0) {
                    return 64;
                }
                return p1 == 1 ? (short) 0 : (short) 32;
            case Const.INS_OFFER:
                return (short) (Const.POINT_LEN + 64);
            case Const.INS_EXPORT:
                if (p1 == 0) {
                    return (short) (Const.POINT_LEN + 64);
                }
                short c = storedCount();
                short plain = (short) (98 + (short) (c * 16));
                return (short) ((short) ((short) ((plain >> 4) + 1) << 4) + 16);
            case Const.INS_IMPORT:
                return p1 == 0 ? (short) 0 : walletInfoLen();
            default:
                ISOException.throwIt(Const.SW_FAULT);
                return 0;
        }
    }

    /** WalletInfo length {@code 35 + 16c} from a fresh read of the committed members block. */
    private short walletInfoLen() {
        return (short) (Const.COMPRESSED_LEN + 2 + (short) (storedCount() * 16));
    }

    /** The committed member count, range-checked independently of the handler's copy. */
    private short storedCount() {
        state.read(State.OFF_MEMBERS, mem.W, (short) 0, (short) 49);
        short c = (short) (mem.W[0] & 0xFF);
        if (c < 1 || c > 3) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return c;
    }

    /**
     * The per-INS length check of the §9.2 checking order: STATUS/ERASE/WAIT {@code 0};
     * VERIFY/CHANGE {@code 32}; CREATE {@code 64/80/96} for {@code P1 = 0} and {@code 96/112/128}
     * for {@code P1 = 1}; PUBLIC_KEY {@code 1 + 4·depth} (a depth byte of 0 with length 1 passes —
     * the command's own data check rejects it with {@code 6A80}).
     */
    private static void checkLength(byte ins, byte p1, byte[] buf, short dataOff, short dataLen) {
        switch (ins) {
            case Const.INS_STATUS:
            case Const.INS_ERASE:
            case Const.INS_WAIT:
                if (dataLen != 0) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                return;
            case Const.INS_VERIFY:
            case Const.INS_CHANGE:
                if (dataLen != Const.HASH_LEN) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                return;
            case Const.INS_CREATE:
                short rest = (short) (dataLen - (p1 == 0 ? 64 : 96));
                if (rest < 0 || rest > 32 || (short) (rest & 0x0F) != 0) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                return;
            case Const.INS_PUBLIC_KEY:
                // the depth-prefix check subsumes dataLen < 1: no byte value makes
                // 0 == 1 + depth*4 hold
                short depth = (short) (buf[dataOff] & 0xFF);
                if (dataLen != (short) (1 + depth * 4)) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                return;
            case Const.INS_SIGN_ECDSA:
                // §9.9: digest(32) ‖ path — a shorter body can't equal 33 + 4·depth ≥ 33;
                // the depth-byte read lands in the APDU buffer (≥ 133 bytes, always)
                if (dataLen != (short) (33 + (buf[(short) (dataOff + 32)] & 0xFF) * 4)) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                return;
            case Const.INS_SIGN_BIP340:
                // §9.10: message(32) ‖ tweak(32) ‖ path — a shorter body can't
                // equal 65 + 4·depth ≥ 65 (the depth-byte read stays in the buffer)
                if (dataLen != (short) (65 + (buf[(short) (dataOff + 64)] & 0xFF) * 4)) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                return;
            case Const.INS_OFFER:
                if (dataLen != 0) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                return;
            case Const.INS_EXPORT:
                if (dataLen != (p1 == 0 ? (short) 226 : Const.HASH_LEN)) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                return;
            case Const.INS_IMPORT:
                if (p1 == 0) {
                    if (dataLen != (short) 226) {
                        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    }
                } else if (dataLen != (short) 160 && dataLen != (short) 176) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                return;
            case Const.INS_SIGN_ED25519:
                // §9.11: begin carries a path (1 + 4·depth), update and finish a
                // 1..236-byte chunk; depth is checked by the command, length here
                // only bounds it
                if (p1 == 0) {
                    // a body under one byte can't equal 1 + 4·depth ≥ 1
                    if (dataLen != (short) (1 + (buf[dataOff] & 0xFF) * 4)) {
                        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    }
                } else if (p1 == 1) {
                    if (dataLen < 1) {
                        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                    }
                } else if (dataLen < 65) {
                    // finish carries chunk(1..172) ‖ d(64), so Lc is 65..236 (design §16)
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                // no upper bound to check: §8.3 (Lc ≤ 248) bounds a record's data at
                // 236 bytes, so no longer chunk can reach the card (§9.11)
                return;
            default:
                // checkLength runs only for §9.2-table INS values; the row lookup and
                // the dispatch switch are what reject anything else
                return;
        }
    }

    /** Receives the full command body; returns the declared Lc. Reception has no status word. */
    private short receiveAll(APDU apdu) {
        short received = apdu.setIncomingAndReceive();
        short lc = apdu.getIncomingLength();
        // every receiveBytes call delivers at least one byte, so the loop needs at most lc
        // calls and lc ≤ 255 (short APDUs, §3) — a call that returns 0 means the delivery is
        // stuck (faulted lc or a transport that stopped) and must fault, not spin
        // W is dead before dispatch. One indexed byte per receive call makes the transport
        // loop self-bounding: lc ≤ 255 for short APDUs, so a stuck or faulted loop reaches the
        // W[256] bound and faults instead of spinning (§16.3).
        byte[] gauge = mem.W;
        short calls = 0;
        while (received < lc) {
            gauge[calls] = 0;
            short n = apdu.receiveBytes((short) (ISO7816.OFFSET_CDATA + received));
            calls++;
            if (n == 0) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            received += n;
        }
        return lc;
    }
}
