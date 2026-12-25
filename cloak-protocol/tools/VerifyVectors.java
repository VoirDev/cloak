import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Independent check of the Cloak protocol v1 test vectors, written from PROTOCOL.md alone. It
 * shares no code with the generator or with any implementation, and uses only the JDK (27+): its
 * HPKE, Ed25519, X25519, ChaCha20-Poly1305 and HKDF. HChaCha20, the canonical encoding, the strict
 * Ed25519 rules, Merkle trees, Crockford base32, the vault log and the section reading rules are
 * written here.
 *
 * <p>Argon2id is not in the JDK, so {@code passwordKey} is taken from the vectors; everything
 * derived from it is recomputed.
 *
 * <p>Every object's keys are checked, so a file, a case or a field this program does not know is a
 * mismatch and never passed over.
 *
 * <p>Usage: {@code java VerifyVectors.java [vector-directory]}
 */
public final class VerifyVectors {
    private static final List<String> FILES = List.of("encoding", "text", "kdf", "aead", "hpke", "signatures",
            "identity", "vault-log", "checkpoints", "sections");
    private static final String[] HEADER = {"protocolVersion", "cryptoSuite", "generator", "description"};

    private static final List<String> ROLES = List.of("viewer", "editor", "admin", "owner");
    private static final List<String> VAULT_KINDS = List.of("personal", "shared");
    private static final List<String> KINDS = List.of("vault_created", "member_added",
            "member_role_set", "member_removed", "member_keys_replaced", "key_rotated", "ownership_transferred", "vault_deleted");
    private static final int VIEWER = 1;
    private static final int EDITOR = 2;
    private static final int ADMIN = 3;
    private static final int OWNER = 4;

    private static final String NIL = "00000000-0000-0000-0000-000000000000";
    private static final String ZERO = "00".repeat(32);
    private static final Pattern SECTION_NAME = Pattern.compile("[a-z][a-z0-9_]{0,63}");

    private static final Map<String, Map<String, Object>> files = new HashMap<>();

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args.length > 0 ? args[0] : "test-vectors/v1");
        Set<String> present;
        try (Stream<Path> entries = Files.list(dir)) {
            present = entries.map(p -> p.getFileName().toString()).collect(Collectors.toCollection(TreeSet::new));
        }
        area("directory");
        check("files", present, FILES.stream().map(f -> f + ".json").collect(Collectors.toCollection(TreeSet::new)));
        for (String name : FILES) files.put(name, map(Json.parse(Files.readString(dir.resolve(name + ".json")))));

        run("identity", VerifyVectors::verifyIdentity, "identities", "statements", "statementNegatives", "encryptionKeys", "refusedHostUserIds",
                "userNamespace", "userIds", "requests");
        run("encoding", VerifyVectors::verifyEncoding, "cases", "notWellFormed");
        run("text", VerifyVectors::verifyText, "crockford", "codes", "fingerprint", "negatives");
        run("kdf", VerifyVectors::verifyKdf, "masterKey", "kdfLimits", "recoveryKeys", "vaultKeys", "localState");
        run("aead", VerifyVectors::verifyAead, "hchacha20", "cases", "negatives", "padding", "paddingNegatives");
        run("hpke", VerifyVectors::verifyHpke, "suite", "cases", "negatives");
        run("signatures", VerifyVectors::verifySignatures, "smallOrderPoints", "cases");
        run("vault-log", VerifyVectors::verifyVaultLog, "enumerations", "vaultKeys", "logs", "negatives");
        run("checkpoints", VerifyVectors::verifyCheckpoints, "emptyRoot", "trees", "order", "authorChecks");
        run("sections", VerifyVectors::verifySections, "writes", "cases", "servedWithAnotherHash", "deletions",
                "deletionCases", "contents", "marks");
        report();
    }

    // -----------------------------------------------------------------------------------------
    // Reporting
    // -----------------------------------------------------------------------------------------

    private interface Body { void run() throws Exception; }

    private interface FileCheck { void run(Map<String, Object> file) throws Exception; }

    private interface Item { void run(Map<String, Object> item) throws Exception; }

    private static final Map<String, int[]> counts = new LinkedHashMap<>();
    private static final List<String> mismatches = new ArrayList<>();
    private static String area;

    private static void area(String name) {
        area = name;
        counts.put(name, new int[2]);
    }

    private static void run(String name, FileCheck body, String... keys) {
        area(name);
        Map<String, Object> file = files.get(name);
        guarded("top-level keys", () -> keys(file, Stream.concat(Stream.of(HEADER), Stream.of(keys)).toArray(String[]::new)));
        check("protocol version", file.get("protocolVersion"), 1L);
        check("crypto suite", file.get("cryptoSuite"), 1L);
        guarded("file", () -> body.run(file));
    }

    /** Runs a check; an exception is a mismatch of that check, and the others still run. */
    private static void guarded(String name, Body body) {
        try {
            body.run();
        } catch (Exception e) {
            check(name, e.toString(), "no exception");
        }
    }

    /** Runs [body] for every object of a list, which must not be empty. */
    private static void each(Map<String, Object> file, String key, Item body) {
        List<Object> items = list(file, key);
        if (items.isEmpty()) check(key, "empty", "at least one");
        for (int i = 0; i < items.size(); i++) {
            Map<String, Object> item = map(items.get(i));
            guarded(key + " " + item.getOrDefault("name", "#" + (i + 1)), () -> body.run(item));
        }
    }

    private static void check(String name, Object got, Object expected) {
        counts.get(area)[0]++;
        if (!Objects.equals(got, expected)) {
            counts.get(area)[1]++;
            mismatches.add(area + ": " + name + "\n  expected " + expected + "\n  got      " + got);
        }
    }

    private static void report() {
        mismatches.forEach(m -> System.out.println("MISMATCH " + m));
        int total = 0;
        for (Map.Entry<String, int[]> c : counts.entrySet()) {
            System.out.printf("%-12s %5d checks, %d mismatches%n", c.getKey(), c.getValue()[0], c.getValue()[1]);
            total += c.getValue()[0];
        }
        if (mismatches.isEmpty()) {
            System.out.println("All " + total + " checks passed.");
        } else {
            System.out.println(mismatches.size() + " of " + total + " checks failed.");
            System.exit(1);
        }
    }

    // -----------------------------------------------------------------------------------------
    // identity.json (§5)
    // -----------------------------------------------------------------------------------------

    /** The public keys of one key version of a user. */
    private record Keys(String userId, long version, byte[] encryption, byte[] signing, byte[] recovery, String digest) {
        static Keys of(Map<String, Object> i) {
            return new Keys(str(i, "userId"), num(i, "keyVersion"), bytes(i, "encryptionPublicKey"), bytes(i, "signingPublicKey"),
                    bytes(i, "recoverySigningPublicKey"), hex(sha256(fingerprintMessage(i))));
        }

        static byte[] fingerprintMessage(Map<String, Object> i) {
            return new Canonical().label("cloak/v1/fingerprint").uuid(str(i, "userId")).u8(1).u32(num(i, "keyVersion"))
                    .key32(str(i, "encryptionPublicKey")).key32(str(i, "signingPublicKey"))
                    .key32(str(i, "recoverySigningPublicKey")).bytes();
        }

        /** §5.1: every public key must be usable. */
        boolean usable() {
            return encryptionKeyReason(encryption) == null && signingKeyReason(signing) == null
                    && signingKeyReason(recovery) == null;
        }
    }

    /** The key versions a verified chain of statements gives, by user and version (§5.2). */
    private static final Map<String, TreeMap<Long, Keys>> trusted = new HashMap<>();

    private static Keys trustedKeys(String userId, long version) {
        TreeMap<Long, Keys> chain = trusted.get(userId);
        return chain == null ? null : chain.get(version);
    }

    private static Map<String, Object> identity(String name) {
        for (Object o : list(files.get("identity"), "identities")) {
            if (str(map(o), "name").equals(name)) return map(o);
        }
        throw new IllegalArgumentException("no identity " + name);
    }

    private static final String[] IDENTITY_KEYS = {"name", "hostUserId", "userId", "keyVersion", "encryptionPrivateKey",
            "signingSeed", "recoveryKey", "recoverySigningSeed",
            "encryptionPublicKey", "signingPublicKey", "recoverySigningPublicKey", "keysDigest"};

    private static void verifyIdentity(Map<String, Object> file) throws Exception {
        String namespace = uuidV5("6ba7b811-9dad-11d1-80b4-00c04fd430c8", utf8("urn:cloak:v1:user"));
        check("user namespace", namespace, str(file, "userNamespace"));

        each(file, "identities", i -> {
            String name = "identity " + str(keys(i, IDENTITY_KEYS), "name");
            byte[] userId = uuid(str(i, "userId"));
            check(name + " user id", uuidV5(namespace, utf8(str(i, "hostUserId"))), str(i, "userId"));
            check(name + " encryption key", hex(x25519(bytes(i, "encryptionPrivateKey"), basePoint())), str(i, "encryptionPublicKey"));
            check(name + " signing key", signsFor(bytes(i, "signingSeed"), bytes(i, "signingPublicKey")), true);
            verifyRecoveryDerivation(name, i, userId);
            check(name + " keys digest", Keys.of(i).digest(), str(i, "keysDigest"));
        });

        each(file, "statements", s -> {
            String userId = str(s, "userId");
            long version = num(s, "keyVersion");
            String name = "statement " + userId + " v" + version;
            Keys keys = null;
            for (Object o : list(file, "identities")) {
                if (str(map(o), "userId").equals(userId) && num(map(o), "keyVersion") == version) keys = Keys.of(map(o));
            }
            String reason = statementReason(s, keys, trustedKeys(userId, version - 1));
            check(name, reason, null);
            check(name + " fields", hex(canonical(list(s, "fields"))), str(s, "message"));
            if (reason == null) trusted.computeIfAbsent(userId, u -> new TreeMap<>()).put(version, keys);
        });
        check("every identity has a statement", trusted.values().stream().mapToInt(Map::size).sum(), list(file, "identities").size());

        each(file, "statementNegatives", n -> {
            keys(n, "name", "identity", "changedKeys?", "previous?", "statement", "reason");
            Map<String, Object> s = map(n.get("statement"));
            Map<String, Object> claimed = new HashMap<>(identity(str(n, "identity")));
            if (n.containsKey("changedKeys")) claimed.putAll(map(n.get("changedKeys")));
            check(str(n, "name") + " fields", hex(canonical(list(s, "fields"))), str(s, "message"));
            check(str(n, "name"), statementReason(s, Keys.of(claimed),
                    n.containsKey("previous") ? Keys.of(identity(str(n, "previous"))) : null), str(n, "reason"));
        });

        each(file, "encryptionKeys", k -> {
            keys(k, "key", "reason");
            String reason = encryptionKeyReason(bytes(k, "key"));
            check("encryption key " + str(k, "key"), reason, k.get("reason"));
            if ("small_order_key".equals(reason)) {
                check("X25519 gives no secret for " + str(k, "key"), refuses(() -> x25519(new byte[32], bytes(k, "key"))), true);
            }
        });

        each(file, "userIds", u -> {
            keys(u, "hostUserId", "userId");
            check("host user id " + str(u, "hostUserId"), validHostUserId(str(u, "hostUserId")), true);
            check("user id of " + str(u, "hostUserId"), uuidV5(namespace, utf8(str(u, "hostUserId"))), str(u, "userId"));
        });

        for (Object refused : list(file, "refusedHostUserIds")) check("host user id " + render(refused), validHostUserId((String) refused), false);

        verifyRequests(map(file.get("requests")));
    }

    /** §5.5: what the recovery key derives. */
    private static void verifyRecoveryDerivation(String name, Map<String, Object> i, byte[] userId) throws Exception {
        byte[] recoverySeed = hkdf(bytes(i, "recoveryKey"), userId, "cloak/v1/recovery-sign", 32);
        check(name + " recovery signing seed", hex(recoverySeed), str(i, "recoverySigningSeed"));
        check(name + " recovery signing key", signsFor(recoverySeed, bytes(i, "recoverySigningPublicKey")), true);
    }

    /** §5.2: null when the statement makes [keys] follow [previous], or start a chain when that is null. */
    private static String statementReason(Map<String, Object> s, Keys keys, Keys previous) {
        keys(s, "userId", "keyVersion", "keysDigest", "previousKeysDigest?", "fields", "message", "signature", "recoverySignature?");
        long version = num(s, "keyVersion");
        if (keys == null || !keys.usable() || !keys.userId().equals(str(s, "userId")) || keys.version() != version) return "bad_statement";
        if (previous == null ? version != 1 : previous.version() != version - 1 || !previous.userId().equals(keys.userId())) return "bad_statement";
        String previousDigest = previous == null ? ZERO : previous.digest();
        if (!keys.digest().equals(str(s, "keysDigest"))) return "bad_statement";
        if (!previousDigest.equals(s.getOrDefault("previousKeysDigest", ZERO))) return "bad_statement";
        byte[] message = new Canonical().label("cloak/v1/key-statement").uuid(keys.userId()).u32(version)
                .key32(keys.digest()).key32(previousDigest).bytes();
        if (!hex(message).equals(str(s, "message"))) return "bad_statement";
        if (signatureReason(keys.signing(), message, bytes(s, "signature")) != null) return "bad_statement";
        if (s.containsKey("recoverySignature") != (previous != null)) return "bad_statement";
        return previous == null || signatureReason(previous.recovery(), message, bytes(s, "recoverySignature")) == null
                ? null : "bad_statement";
    }

    private static void verifyRequests(Map<String, Object> requests) throws Exception {
        keys(requests, "signer", "credentials", "identityDeletion", "vaultAcceptance", "keyReplacement");
        Map<String, Object> signer = keys(map(requests.get("signer")), "userId", "keyVersion");
        Keys keys = trustedKeys(str(signer, "userId"), num(signer, "keyVersion"));

        Map<String, Object> c = keys(map(requests.get("credentials")), "privateKeyBundle", "credentialsVersion", "kdf", "fields", "message", "signature");
        Map<String, Object> kdf = keys(map(c.get("kdf")), "salt", "memoryKib", "iterations", "parallelism");
        byte[] bundle = bytes(c, "privateKeyBundle");
        check("credentials: bundle is a format 1 blob (§4)", bundle[0] & 0xff, 1);
        check("credentials: bundle size (§13)", (long) bundle.length, 138 + 32 * (keys.version() - 1));
        check("credentials: kdf parameters", kdfAccepted(kdf), true);
        verifyRequest("credentials", c, new Canonical().label("cloak/v1/credentials").uuid(keys.userId()).u32(keys.version())
                .u32(num(c, "credentialsVersion")).raw(sha256(bundle)).raw(sha256(bytes(kdf, "salt")))
                .u32(num(kdf, "memoryKib")).u32(num(kdf, "iterations")).u8(num(kdf, "parallelism")), keys);

        Map<String, Object> d = keys(map(requests.get("identityDeletion")), "credentialsVersion", "notAfter", "fields", "message", "signature", "recoverySignature");
        verifyRequest("identity deletion", d, new Canonical().label("cloak/v1/identity-deletion").uuid(keys.userId())
                .u32(keys.version()).u32(num(d, "credentialsVersion")).u64(num(d, "notAfter")), keys);

        Map<String, Object> a = keys(map(requests.get("vaultAcceptance")), "vaultId", "logSeq", "logHeadHash", "fields", "message", "signature");
        verifyRequest("vault acceptance", a, new Canonical().label("cloak/v1/vault-acceptance").uuid(keys.userId())
                .u32(keys.version()).uuid(str(a, "vaultId")).u64(num(a, "logSeq")).key32(str(a, "logHeadHash")), keys);

        Map<String, Object> r = keys(map(requests.get("keyReplacement")), "keysDigest", "notAfter", "fields", "message", "signature");
        check("key replacement names the new keys", str(r, "keysDigest"), keys.digest());
        verifyRequest("key replacement", r, new Canonical().label("cloak/v1/key-replacement").uuid(keys.userId()).u32(keys.version())
                .key32(keys.digest()).u64(num(r, "notAfter")), keys);
    }

    private static void verifyRequest(String name, Map<String, Object> request, Canonical expected, Keys keys) {
        byte[] message = expected.bytes();
        check(name + " message", hex(message), str(request, "message"));
        check(name + " fields", hex(canonical(list(request, "fields"))), str(request, "message"));
        check(name + " signature", signatureReason(keys.signing(), message, bytes(request, "signature")), null);
        if (request.containsKey("recoverySignature")) {
            check(name + " recovery signature", signatureReason(keys.recovery(), message, bytes(request, "recoverySignature")), null);
        }
    }

    // -----------------------------------------------------------------------------------------
    // encoding.json (§3)
    // -----------------------------------------------------------------------------------------

    /** The label and field types PROTOCOL.md gives each message of encoding.json; null for encoding-only cases. */
    private static final Map<String, String> LAYOUTS = new HashMap<>();

    static {
        LAYOUTS.put("private-key-bundle-ad", "cloak/v1/private-key-bundle uuid u8 u32");
        LAYOUTS.put("recovery-key-bundle-ad", "cloak/v1/recovery-key-bundle uuid u8 u32");
        LAYOUTS.put("fingerprint-message", "cloak/v1/fingerprint uuid u8 u32 key32 key32 key32");
        LAYOUTS.put("key-statement-v1", "cloak/v1/key-statement uuid u32 digest32 digest32");
        LAYOUTS.put("key-statement-v2", "cloak/v1/key-statement uuid u32 digest32 digest32");
        LAYOUTS.put("key-replacement-message", "cloak/v1/key-replacement uuid u32 digest32 u64");
        LAYOUTS.put("credentials-message", "cloak/v1/credentials uuid u32 u32 digest32 digest32 u32 u32 u8");
        LAYOUTS.put("identity-deletion-message", "cloak/v1/identity-deletion uuid u32 u32 u64");
        LAYOUTS.put("envelope-context", "cloak/v1/vault-key uuid u32 uuid u32");
        LAYOUTS.put("vault-previous-ad", "cloak/v1/vault-previous uuid u32 u32");
        String log = "cloak/v1/vault-log uuid u64 digest32 u8 u8 uuid u8 u32 digest32 u32 digest32 digest32"
                + " uuid u32";
        LAYOUTS.put("vault-log-message", log);
        LAYOUTS.put("vault-log-message-absent-fields", log);
        LAYOUTS.put("vault-acceptance", "cloak/v1/vault-acceptance uuid u32 uuid u64 digest32");
        LAYOUTS.put("section-content-ad", "cloak/v1/section-content uuid uuid str u32");
        LAYOUTS.put("section-write-message", "cloak/v1/section-write uuid uuid str u32 u64 flag u64 digest32 digest32"
                + " uuid u32 digest32");
        LAYOUTS.put("node-deletion-message", "cloak/v1/node-deletion uuid uuid u64 digest32 digest32 uuid u32");
        LAYOUTS.put("local-record-ad", "cloak/v1/local-state str");
        LAYOUTS.put("nil-and-zero", null);
        LAYOUTS.put("unicode-string", null);
        LAYOUTS.put("u64-large", null);
    }

    private static void verifyEncoding(Map<String, Object> file) {
        Set<String> seen = new HashSet<>();
        each(file, "cases", c -> {
            String name = str(keys(c, "name", "fields", "expected"), "name");
            seen.add(name);
            check(name, hex(canonical(list(c, "fields"))), str(c, "expected"));
            if (LAYOUTS.get(name) == null) return;
            String layout = list(c, "fields").stream()
                    .map(f -> str(map(f), "type").equals("label") ? str(map(f), "value") : str(map(f), "type"))
                    .collect(Collectors.joining(" "));
            check(name + " layout", layout, LAYOUTS.get(name));
        });
        check("known cases", new TreeSet<>(seen), new TreeSet<>(LAYOUTS.keySet()));
        List<Object> notWellFormed = list(file, "notWellFormed");
        check("strings that are not well-formed", notWellFormed.isEmpty(), false);
        for (int i = 0; i < notWellFormed.size(); i++) {
            String s = (String) notWellFormed.get(i);
            check("not well-formed #" + (i + 1), refuses(() -> new Canonical().str(s)), true);
        }
    }

    // -----------------------------------------------------------------------------------------
    // text.json (§10)
    // -----------------------------------------------------------------------------------------

    private static final String CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    private record CodeKind(String prefix, int length, int checksum) {}

    private static final Map<String, CodeKind> CODES = Map.of("secretKey", new CodeKind("CS1", 16, 1),
            "recoveryKey", new CodeKind("CR1", 32, 3));
    private static final CodeKind FINGERPRINT = new CodeKind("", 20, 0);

    private static void verifyText(Map<String, Object> file) throws Exception {
        each(file, "crockford", c -> {
            keys(c, "input", "expected");
            check("crockford " + str(c, "input"), crockford(bytes(c, "input")), str(c, "expected"));
        });
        Set<String> kinds = new HashSet<>();
        each(file, "codes", c -> {
            String name = str(keys(c, "kind", "bytes", "code", "alsoAccepted"), "kind");
            kinds.add(name);
            CodeKind kind = CODES.get(name);
            check(name + " code", encodeCode(kind, bytes(c, "bytes")), str(c, "code"));
            check(name + " decoded", decodeCode(kind, str(c, "code")), str(c, "bytes"));
            for (Object also : list(c, "alsoAccepted")) check(name + " decoded from " + also, decodeCode(kind, (String) also), str(c, "bytes"));
        });
        check("kinds of codes", kinds, CODES.keySet());

        Map<String, Object> f = keys(map(file.get("fingerprint")), "identity", "message", "digest", "code");
        Map<String, Object> i = keys(map(f.get("identity")), IDENTITY_KEYS);
        check("fingerprint identity", render(i), render(identity(str(i, "name"))));
        byte[] message = Keys.fingerprintMessage(i);
        check("fingerprint message", hex(message), str(f, "message"));
        check("fingerprint digest", hex(sha256(message)), str(f, "digest"));
        byte[] shown = Arrays.copyOf(sha256(message), 20);
        check("fingerprint code", encodeCode(FINGERPRINT, shown), str(f, "code"));
        check("fingerprint decoded", decodeCode(FINGERPRINT, str(f, "code")), hex(shown));

        each(file, "negatives", n -> {
            keys(n, "name", "kind", "code", "reason");
            check(str(n, "name"), decodeCode(CODES.get(str(n, "kind")), str(n, "code")), str(n, "reason"));
        });
    }

    private static String crockford(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        int buffer = 0;
        int bits = 0;
        for (byte b : bytes) {
            buffer = (buffer << 8 | b & 0xff) & 0xfff;
            bits += 8;
            for (; bits >= 5; bits -= 5) out.append(CROCKFORD.charAt(buffer >> bits - 5 & 31));
        }
        if (bits > 0) out.append(CROCKFORD.charAt(buffer << 5 - bits & 31));
        return out.toString();
    }

    private static String encodeCode(CodeKind kind, byte[] data) {
        String digits = crockford(concat(data, Arrays.copyOf(sha256(data), kind.checksum())));
        String groups = digits.replaceAll("(.{4})(?!$)", "$1-");
        return kind.prefix().isEmpty() ? groups : kind.prefix() + "-" + groups;
    }

    /** The decoded bytes as hex, or `bad_code`. */
    private static String decodeCode(CodeKind kind, String code) {
        StringBuilder digits = new StringBuilder();
        for (char c : code.toCharArray()) {
            if (c == '-' || c == ' ') continue;
            if (c >= 'a' && c <= 'z') c -= 32;
            digits.append(c == 'O' ? '0' : c == 'I' || c == 'L' ? '1' : c);
        }
        int size = kind.length() + kind.checksum();
        if (!digits.toString().startsWith(kind.prefix())) return "bad_code";
        String body = digits.substring(kind.prefix().length());
        if (body.length() != (size * 8 + 4) / 5) return "bad_code";
        BigInteger value = BigInteger.ONE;
        for (char c : body.toCharArray()) {
            int digit = CROCKFORD.indexOf(c);
            if (digit < 0) return "bad_code";
            value = value.shiftLeft(5).or(BigInteger.valueOf(digit));
        }
        int padding = body.length() * 5 - size * 8;
        if (value.getLowestSetBit() < padding) return "bad_code";
        byte[] raw = value.shiftRight(padding).toByteArray();
        byte[] data = Arrays.copyOfRange(raw, 1, 1 + kind.length());
        byte[] checksum = Arrays.copyOfRange(raw, 1 + kind.length(), 1 + size);
        return Arrays.equals(checksum, Arrays.copyOf(sha256(data), kind.checksum())) ? hex(data) : "bad_code";
    }

    // -----------------------------------------------------------------------------------------
    // kdf.json (§5.3–§5.5, §6.1, §15)
    // -----------------------------------------------------------------------------------------

    private static void verifyKdf(Map<String, Object> file) throws Exception {
        Map<String, Object> m = keys(map(file.get("masterKey")), "userId", "password", "passwordUtf8", "kdf", "secretKey",
                "passwordKey", "secretKeyMaterial", "masterKey", "privateKeyBundleKey");
        check("password", hex(utf8(Normalizer.normalize(str(m, "password"), Normalizer.Form.NFKC))), str(m, "passwordUtf8"));
        Map<String, Object> parameters = keys(map(m.get("kdf")), "salt", "memoryKib", "iterations", "parallelism");
        check("kdf parameters", kdfAccepted(parameters), true);
        byte[] material = hkdf(bytes(m, "secretKey"), uuid(str(m, "userId")), "cloak/v1/secret-key", 32);
        check("secret key material", hex(material), str(m, "secretKeyMaterial"));
        byte[] master = bytes(m, "passwordKey");
        for (int i = 0; i < 32; i++) master[i] ^= material[i];
        check("master key", hex(master), str(m, "masterKey"));
        check("private key bundle key", hex(hkdf(master, new byte[0], "cloak/v1/private-key-bundle", 32)), str(m, "privateKeyBundleKey"));

        Map<String, Object> limits = keys(map(file.get("kdfLimits")), "accept", "refuse");
        for (String verdict : List.of("accept", "refuse")) {
            each(limits, verdict, l -> check("kdf limits " + keys(l, "salt", "memoryKib", "iterations", "parallelism"), kdfAccepted(l), verdict.equals("accept")));
        }

        each(file, "recoveryKeys", r -> {
            keys(r, "userId", "keyVersion", "recoveryKey", "recoveryKeyBundleKey", "recoverySigningSeed", "recoverySigningPublicKey");
            String name = "recovery key v" + num(r, "keyVersion");
            byte[] userId = uuid(str(r, "userId"));
            check(name + " bundle key", hex(hkdf(bytes(r, "recoveryKey"), userId, "cloak/v1/recovery-key-bundle", 32)), str(r, "recoveryKeyBundleKey"));
            verifyRecoveryDerivation(name, r, userId);
            check(name + " is the identity's", str(r, "recoverySigningPublicKey"), hex(trustedKeys(str(r, "userId"), num(r, "keyVersion")).recovery()));
        });

        each(file, "vaultKeys", v -> {
            keys(v, "vaultId", "keyVersion", "vaultKey", "contentKey", "wrapKey", "keyCommitment");
            String name = "vault key " + str(v, "vaultId") + " v" + num(v, "keyVersion");
            byte[] key = bytes(v, "vaultKey");
            check(name + " content key", hex(contentKey(key, str(v, "vaultId"))), str(v, "contentKey"));
            check(name + " wrap key", hex(wrapKey(key, str(v, "vaultId"))), str(v, "wrapKey"));
            check(name + " commitment", commitment(key, str(v, "vaultId"), num(v, "keyVersion")), str(v, "keyCommitment"));
        });

        each(file, "localState", l -> {
            keys(l, "userId", "localStateKey", "recordKey");
            check("local state record key", hex(hkdf(bytes(l, "localStateKey"), uuid(str(l, "userId")), "cloak/v1/local-state", 32)), str(l, "recordKey"));
        });
    }

    /** §5.3: the parameters a client accepts. */
    private static boolean kdfAccepted(Map<String, Object> p) {
        long memory = num(p, "memoryKib");
        long iterations = num(p, "iterations");
        return memory >= 65_536 && memory <= 1_048_576 && iterations >= 2 && iterations <= 10
                && num(p, "parallelism") == 1 && bytes(p, "salt").length == 16;
    }

    private static byte[] contentKey(byte[] vaultKey, String vaultId) throws Exception {
        return hkdf(vaultKey, uuid(vaultId), "cloak/v1/vault-content", 32);
    }

    private static byte[] wrapKey(byte[] vaultKey, String vaultId) throws Exception {
        return hkdf(vaultKey, uuid(vaultId), "cloak/v1/vault-wrap", 32);
    }

    private static String commitment(byte[] vaultKey, String vaultId, long version) throws Exception {
        return hex(hkdf(vaultKey, new Canonical().uuid(vaultId).u32(version).bytes(), "cloak/v1/vault-key-commit", 32));
    }

    /** The key of a vault's version, from kdf.json. */
    private static byte[] vaultKey(String vaultId, long version) {
        for (Object o : list(files.get("kdf"), "vaultKeys")) {
            if (str(map(o), "vaultId").equals(vaultId) && num(map(o), "keyVersion") == version) return bytes(map(o), "vaultKey");
        }
        throw new IllegalArgumentException("no key of " + vaultId + " v" + version);
    }

    // -----------------------------------------------------------------------------------------
    // aead.json (§4, §5.4, §5.5, §6.2, §8.1, §15)
    // -----------------------------------------------------------------------------------------

    private static final String SHARED_VAULT = "0192f5a3-0000-7aaa-8bbb-0123456789cd";

    private record Sealed(byte[] key, byte[] ad, byte[] plaintext) {}

    private static void verifyAead(Map<String, Object> file) throws Exception {
        Map<String, Object> h = keys(map(file.get("hchacha20")), "source", "key", "nonce", "subkey");
        check("HChaCha20", hex(hchacha20(bytes(h, "key"), bytes(h, "nonce"))), str(h, "subkey"));

        Set<String> seen = new TreeSet<>();
        each(file, "cases", c -> {
            String name = str(keys(c, "name", "key", "nonce", "ad", "plaintext", "blob", "note?"), "name");
            seen.add(name);
            byte[] nonce = bytes(c, "nonce");
            byte[] sealed = xchacha(Cipher.ENCRYPT_MODE, bytes(c, "key"), nonce, bytes(c, "ad"), bytes(c, "plaintext"));
            check(name + " sealed", hex(concat(new byte[] {1}, nonce, sealed)), str(c, "blob"));
            check(name + " opened", hex(openBlob(bytes(c, "key"), bytes(c, "ad"), bytes(c, "blob"))), str(c, "plaintext"));
            Sealed expected = expectedBlob(name);
            check(name + " key", str(c, "key"), hex(expected.key()));
            check(name + " ad", str(c, "ad"), hex(expected.ad()));
            check(name + " plaintext", str(c, "plaintext"), hex(expected.plaintext()));
        });
        check("known cases", seen, new TreeSet<>(Set.of("private-key-bundle-v1", "private-key-bundle-v2", "recovery-key-bundle-v1",
                "section-content", "previous-wrapped-key", "previous-wrapped-key-over-a-spoiled-version", "local-record")));

        each(file, "negatives", n -> {
            keys(n, "name", "ad", "blob", "key", "reason");
            check(str(n, "name"), openBlob(bytes(n, "key"), bytes(n, "ad"), bytes(n, "blob")) == null ? "decryption_failed" : null, str(n, "reason"));
        });
        each(file, "padding", p -> {
            keys(p, "input", "padded");
            check("padded " + bytes(p, "input").length, hex(pad(bytes(p, "input"))), str(p, "padded"));
            check("unpadded " + bytes(p, "input").length, hex(unpad(bytes(p, "padded"))), str(p, "input"));
        });
        each(file, "paddingNegatives", n -> {
            keys(n, "name", "input", "reason");
            check(str(n, "name"), unpad(bytes(n, "input")) == null ? "bad_padding" : null, str(n, "reason"));
        });
    }

    /** What PROTOCOL.md says the named blob holds, from the keys of the other files. */
    private static Sealed expectedBlob(String name) throws Exception {
        Map<String, Object> v1 = identity("alice-v1");
        Map<String, Object> v2 = identity("alice-v2");
        Map<String, Object> kdf = files.get("kdf");
        byte[] masterKey = bytes(map(kdf.get("masterKey")), "masterKey");
        byte[] bundleKey = hkdf(masterKey, new byte[0], "cloak/v1/private-key-bundle", 32);
        byte[] local1 = bytes(map(list(kdf, "localState").get(0)), "localStateKey");
        byte[] local2 = bytes(map(list(kdf, "localState").get(1)), "localStateKey");
        byte[] bundle1 = concat(new byte[] {1}, bytes(v1, "encryptionPrivateKey"), bytes(v1, "signingSeed"), local1);
        return switch (name) {
            case "private-key-bundle-v1" -> new Sealed(bundleKey, bundleAd("cloak/v1/private-key-bundle", v1), bundle1);
            case "private-key-bundle-v2" -> new Sealed(bundleKey, bundleAd("cloak/v1/private-key-bundle", v2),
                    concat(new byte[] {1}, bytes(v2, "encryptionPrivateKey"), bytes(v2, "signingSeed"), local2, bytes(v1, "encryptionPrivateKey")));
            case "recovery-key-bundle-v1" -> new Sealed(
                    hkdf(bytes(v1, "recoveryKey"), uuid(str(v1, "userId")), "cloak/v1/recovery-key-bundle", 32),
                    bundleAd("cloak/v1/recovery-key-bundle", v1), bundle1);
            case "section-content" -> new Sealed(contentKey(vaultKey(SHARED_VAULT, 1), SHARED_VAULT),
                    contentAd(SHARED_VAULT, str(header(map(list(files.get("sections"), "writes").stream()
                            .filter(w -> str(map(w), "name").equals("shared/general-1")).findFirst().orElseThrow())), "nodeId"), "general", 1),
                    pad(utf8("{\"name\":\"db-1\"}")));
            case "previous-wrapped-key" -> previousWrappedKey(2, 1);
            case "previous-wrapped-key-over-a-spoiled-version" -> previousWrappedKey(3, 1);
            case "local-record" -> new Sealed(hkdf(local1, uuid(str(v1, "userId")), "cloak/v1/local-state", 32),
                    new Canonical().label("cloak/v1/local-state").str("cloak/v1/" + str(v1, "userId") + "/pins").bytes(),
                    utf8("{\"pins\":[]}"));
            default -> throw new IllegalArgumentException("unknown case " + name);
        };
    }

    private static byte[] bundleAd(String label, Map<String, Object> identity) {
        return new Canonical().label(label).uuid(str(identity, "userId")).u8(1).u32(num(identity, "keyVersion")).bytes();
    }

    private static Sealed previousWrappedKey(long version, long previousVersion) throws Exception {
        return new Sealed(wrapKey(vaultKey(SHARED_VAULT, version), SHARED_VAULT), new Canonical().label("cloak/v1/vault-previous")
                .uuid(SHARED_VAULT).u32(version).u32(previousVersion).bytes(), vaultKey(SHARED_VAULT, previousVersion));
    }

    private static byte[] contentAd(String vaultId, String nodeId, String sectionName, long vaultKeyVersion) {
        return new Canonical().label("cloak/v1/section-content").uuid(vaultId).uuid(nodeId).str(sectionName).u32(vaultKeyVersion).bytes();
    }

    /** §4: opens an encrypted blob, or gives null. */
    private static byte[] openBlob(byte[] key, byte[] ad, byte[] blob) {
        if (blob.length < 41 || blob[0] != 1) return null;
        try {
            return xchacha(Cipher.DECRYPT_MODE, key, Arrays.copyOfRange(blob, 1, 25), ad, Arrays.copyOfRange(blob, 25, blob.length));
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] pad(byte[] content) {
        byte[] padded = Arrays.copyOf(content, (content.length / 256 + 1) * 256);
        padded[content.length] = (byte) 0x80;
        return padded;
    }

    /** §8.1: strips the padding, or gives null. */
    private static byte[] unpad(byte[] padded) {
        if (padded.length == 0 || padded.length % 256 != 0) return null;
        int marker = padded.length - 1;
        while (marker > 0 && padded[marker] == 0) marker--;
        return padded[marker] == (byte) 0x80 && padded.length - marker <= 256 ? Arrays.copyOf(padded, marker) : null;
    }

    // -----------------------------------------------------------------------------------------
    // hpke.json (§4, §6.3)
    // -----------------------------------------------------------------------------------------

    private static void verifyHpke(Map<String, Object> file) throws Exception {
        Map<String, Object> suite = keys(map(file.get("suite")), "kemId", "kdfId", "aeadId");
        check("suite", render(suite), render(Map.of("kemId", "0x0020", "kdfId", "0x0001", "aeadId", "0x0003")));
        each(file, "cases", c -> {
            String name = str(keys(c, "name", "vaultId", "vaultKeyVersion", "recipient", "skR", "pkR", "ikmE", "skE", "enc", "info",
                    "aad", "plaintext", "blob"), "name");
            Map<String, Object> recipient = identity(str(c, "recipient"));
            check(name + " skR", str(c, "skR"), str(recipient, "encryptionPrivateKey"));
            check(name + " pkR", str(c, "pkR"), str(recipient, "encryptionPublicKey"));
            check(name + " skE", hex(hpkeDeriveKey(bytes(c, "ikmE"))), str(c, "skE"));
            check(name + " enc", hex(x25519(bytes(c, "skE"), basePoint())), str(c, "enc"));
            check(name + " info", str(c, "info"), hex(utf8("cloak/v1/vault-key")));
            check(name + " aad", hex(new Canonical().label("cloak/v1/vault-key").uuid(str(c, "vaultId")).u32(num(c, "vaultKeyVersion"))
                    .uuid(str(recipient, "userId")).u32(num(recipient, "keyVersion")).bytes()), str(c, "aad"));
            check(name + " plaintext", str(c, "plaintext"), hex(vaultKey(str(c, "vaultId"), num(c, "vaultKeyVersion"))));
            byte[] blob = bytes(c, "blob");
            check(name + " size", blob.length, 81);
            check(name + " enc in the blob", hex(Arrays.copyOfRange(blob, 1, 33)), str(c, "enc"));
            check(name + " opened", openEnvelope(c), str(c, "plaintext"));
        });
        each(file, "negatives", n -> {
            keys(n, "name", "skR", "info", "aad", "blob", "reason");
            check(str(n, "name"), openEnvelope(n), str(n, "reason"));
        });
    }

    /** The plaintext as hex, or `decryption_failed`. */
    private static String openEnvelope(Map<String, Object> c) {
        byte[] blob = bytes(c, "blob");
        if (blob.length < 49 || blob[0] != 1) return "decryption_failed";
        try {
            return hex(hpkeOpen(bytes(c, "skR"), bytes(c, "info"), bytes(c, "aad"),
                    Arrays.copyOfRange(blob, 1, 33), Arrays.copyOfRange(blob, 33, blob.length)));
        } catch (java.security.GeneralSecurityException e) {
            return "decryption_failed";
        }
    }

    /** RFC 9180 single-shot Open in mode_base, by the JDK. */
    private static byte[] hpkeOpen(byte[] skR, byte[] info, byte[] aad, byte[] enc, byte[] ciphertext) throws java.security.GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("HPKE");
        cipher.init(Cipher.DECRYPT_MODE, x25519Private(skR), javax.crypto.spec.HPKEParameterSpec.of(
                javax.crypto.spec.HPKEParameterSpec.KEM_DHKEM_X25519_HKDF_SHA256,
                javax.crypto.spec.HPKEParameterSpec.KDF_HKDF_SHA256,
                javax.crypto.spec.HPKEParameterSpec.AEAD_CHACHA20_POLY1305).withInfo(info).withEncapsulation(enc));
        cipher.updateAAD(aad);
        return cipher.doFinal(ciphertext);
    }

    /** RFC 9180 §7.1.3 DeriveKeyPair for DHKEM(X25519, HKDF-SHA256). */
    private static byte[] hpkeDeriveKey(byte[] ikm) throws Exception {
        byte[] suite = concat(utf8("KEM"), new byte[] {0, 0x20});
        byte[] prk = hmac(new byte[32], concat(utf8("HPKE-v1"), suite, utf8("dkp_prk"), ikm));
        return hmac(prk, concat(new byte[] {0, 32}, utf8("HPKE-v1"), suite, utf8("sk"), new byte[] {1}));
    }

    // -----------------------------------------------------------------------------------------
    // signatures.json (§2, §4, §11)
    // -----------------------------------------------------------------------------------------

    private static final BigInteger GROUP_ORDER = BigInteger.TWO.pow(252).add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger FIELD_PRIME = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    /** The canonical encodings of the eight Ed25519 points of small order. */
    private static final Set<String> SMALL_ORDER_POINTS = Set.of(
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85");

    /** The u-coordinates of the five X25519 points of small order. */
    private static final Set<String> SMALL_ORDER_COORDINATES = Set.of(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157");

    private static void verifySignatures(Map<String, Object> file) {
        check("small-order points", new HashSet<>(list(file, "smallOrderPoints")), SMALL_ORDER_POINTS);
        each(file, "cases", c -> {
            keys(c, "name", "publicKey", "message", "signature", "reason");
            check(str(c, "name"), signatureReason(bytes(c, "publicKey"), bytes(c, "message"), bytes(c, "signature")), c.get("reason"));
        });
    }

    /** §2: null when the signature blob is valid, else the reason, in the order the text gives. */
    private static String signatureReason(byte[] publicKey, byte[] message, byte[] blob) {
        String keyReason = signingKeyReason(publicKey);
        if (keyReason != null) return keyReason;
        if (blob.length != 65) return "bad_signature";
        byte[] r = Arrays.copyOfRange(blob, 1, 33);
        byte[] s = Arrays.copyOfRange(blob, 33, 65);
        if (littleEndian(s).compareTo(GROUP_ORDER) >= 0 || !canonicalPoint(r)) return "non_canonical_signature";
        if (blob[0] != 1 || SMALL_ORDER_POINTS.contains(hex(r))) return "bad_signature";
        try {
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(
                    new X509EncodedKeySpec(concat(HexFormat.of().parseHex("302a300506032b6570032100"), publicKey)));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(concat(r, s)) ? null : "bad_signature";
        } catch (java.security.GeneralSecurityException e) {
            return "bad_signature";
        }
    }

    private static String signingKeyReason(byte[] key) {
        if (key.length != 32 || !canonicalPoint(key)) return "non_canonical_key";
        return SMALL_ORDER_POINTS.contains(hex(key)) ? "small_order_key" : null;
    }

    /** §5.1: the X25519 key's top bit is clear, u is below p, and the point is not of small order. */
    private static String encryptionKeyReason(byte[] key) {
        if (key.length != 32 || littleEndian(key).compareTo(FIELD_PRIME) >= 0) return "non_canonical_key";
        return SMALL_ORDER_COORDINATES.contains(hex(key)) ? "small_order_key" : null;
    }

    /** §2: y is below p, and the sign bit is clear where x is 0 (y = 1 and y = p − 1). */
    private static boolean canonicalPoint(byte[] point) {
        BigInteger encoded = littleEndian(point);
        BigInteger y = encoded.clearBit(255);
        if (y.compareTo(FIELD_PRIME) >= 0) return false;
        boolean zeroX = y.equals(BigInteger.ONE) || y.equals(FIELD_PRIME.subtract(BigInteger.ONE));
        return !(zeroX && encoded.testBit(255));
    }

    private static BigInteger littleEndian(byte[] b) {
        byte[] reversed = new byte[b.length];
        for (int i = 0; i < b.length; i++) reversed[i] = b[b.length - 1 - i];
        return new BigInteger(1, reversed);
    }

    /** Whether the seed's signatures verify under the public key. */
    private static boolean signsFor(byte[] seed, byte[] publicKey) throws Exception {
        byte[] probe = utf8("key pair probe");
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(KeyFactory.getInstance("Ed25519").generatePrivate(
                new PKCS8EncodedKeySpec(concat(HexFormat.of().parseHex("302e020100300506032b657004220420"), seed))));
        signer.update(probe);
        return signatureReason(publicKey, probe, concat(new byte[] {1}, signer.sign())) == null;
    }

    // -----------------------------------------------------------------------------------------
    // The vault log (§7)
    // -----------------------------------------------------------------------------------------

    /** One entry as served. A field that is absent reads as its absent value (§3). */
    private record Entry(Map<String, Object> served, Map<String, Object> fields) {
        static Entry of(Map<String, Object> served) {
            keys(served, "entry", "previousHash", "fields?", "message?", "entryHash?", "signature", "confirmation?", "checkpointLeaves?");
            return new Entry(served, keys(map(served.get("entry")), "vaultId", "seq", "kind", "keyVersion", "authorUserId",
                    "authorKeyVersion", "vaultKind?", "subjectUserId?", "role?", "subjectKeys?", "subjectKeyVersion?", "keyCommitment?",
                    "checkpoint?"));
        }

        String kind() { return str(fields, "kind"); }
        long seq() { return num(fields, "seq"); }
        long keyVersion() { return num(fields, "keyVersion"); }
        String author() { return str(fields, "authorUserId"); }
        long authorVersion() { return num(fields, "authorKeyVersion"); }
        String subject() { return text("subjectUserId", NIL); }
        String subjectKeys() { return text("subjectKeys", ZERO); }
        long subjectVersion() { return number("subjectKeyVersion"); }
        boolean aboutItself() { return author().equals(subject()); }
        int role() { return code(ROLES, "role"); }
        String checkpoint() { return text("checkpoint", ZERO); }

        String text(String name, String absent) { return (String) fields.getOrDefault(name, absent); }
        long number(String name) { return (Long) fields.getOrDefault(name, 0L); }

        int code(List<String> names, String name) {
            if (!fields.containsKey(name)) return 0;
            int index = names.indexOf(str(fields, name));
            if (index < 0) throw new IllegalArgumentException("unknown " + name);
            return index + 1;
        }

        /** Whether a field holds something else than its absent value. */
        boolean has(String name) {
            Object value = fields.get(name);
            return value != null && !value.equals(NIL) && !value.equals(ZERO) && !value.equals(0L);
        }

        /** §7.1; refuses a field outside the range of its type. */
        byte[] message() {
            return new Canonical().label("cloak/v1/vault-log").uuid(str(fields, "vaultId")).u64(seq())
                    .key32(str(served, "previousHash")).u8(code(KINDS, "kind")).u8(code(VAULT_KINDS, "vaultKind")).uuid(subject()).u8(role())
                    .u32(keyVersion()).key32(subjectKeys()).u32(subjectVersion()).key32(text("keyCommitment", ZERO))
                    .key32(checkpoint())
                    .uuid(author()).u32(authorVersion()).bytes();
        }
    }

    private record Member(int role, long version, String digest) {}

    /** What replaying a log by §7.6 gives: its state, or the reason and place it is refused. */
    private static final class Log {
        final String vaultId;
        final List<Entry> entries = new ArrayList<>();
        final List<String> hashes = new ArrayList<>();
        /** The members after each entry; index 0 is before the first. */
        final List<Map<String, Member>> membersAfter = new ArrayList<>(List.of(Map.of()));
        /** The state after each entry, in the form vault-log.json gives it. */
        final List<Map<String, Object>> states = new ArrayList<>();
        final Map<String, Member> members = new HashMap<>();
        final Map<String, Long> highestVersion = new HashMap<>();
        String kind;
        boolean deleted;
        long keyVersion;
        String reason;
        long failSeq;

        Log(String vaultId, List<Map<String, Object>> served) {
            this.vaultId = vaultId;
            for (Map<String, Object> s : served) {
                Entry e = Entry.of(s);
                reason = refusal(e);
                if (reason != null) {
                    failSeq = entries.size() + 1;
                    return;
                }
                apply(e);
            }
        }

        private String refusal(Entry e) {
            byte[] message;
            List<Object> leaves = e.served().containsKey("checkpointLeaves") ? list(e.served(), "checkpointLeaves") : List.of();
            try {
                message = e.message();
                for (Object leaf : leaves) leafData(map(leaf));
            } catch (IllegalArgumentException malformed) {
                return "malformed";
            }
            String reason = chainReason(e, message);
            if (reason == null) reason = authorReason(e, message);
            if (reason == null) reason = ruleReason(e);
            if (reason == null && e.has("checkpoint")) reason = leavesReason(e, leaves);
            return reason;
        }

        /** §7.6 rule 1. */
        private String chainReason(Entry e, byte[] message) {
            boolean continues = e.seq() == entries.size() + 1 && str(e.fields(), "vaultId").equals(vaultId)
                    && str(e.served(), "previousHash").equals(entries.isEmpty() ? ZERO : hashes.getLast())
                    && hex(sha256(message)).equals(e.served().get("entryHash"));
            if (!continues) return "broken_chain";
            return deleted ? "vault_deleted" : null;
        }

        /** §7.6 rule 2. */
        private String authorReason(Entry e, byte[] message) {
            if (entries.isEmpty() != e.kind().equals("vault_created")) return "invalid_entry";
            Member author = members.get(e.author());
            if (!entries.isEmpty() && author == null) return "not_authorized";
            boolean commitsOwnKeys = e.kind().equals("vault_created") || e.kind().equals("member_keys_replaced");
            Keys keys = trustedKeys(e.author(), e.authorVersion());
            if (keys == null || !keys.digest().equals(commitsOwnKeys ? e.subjectKeys() : author.digest())) return "unverified_keys";
            String reason = signatureReason(keys.signing(), message, bytes(e.served(), "signature"));
            if (reason != null) return reason;
            boolean confirmed = e.served().containsKey("confirmation");
            if (!e.kind().equals("ownership_transferred")) return confirmed ? "unexpected_field" : null;
            return confirmed ? signatureReason(keys.recovery(), message, bytes(e.served(), "confirmation")) : "missing_confirmation";
        }

        /** §7.2, the "Set fields" of each kind. */
        private static final Map<String, String> SET_FIELDS = Map.of(
                "vault_created", "subjectUserId role vaultKind subjectKeys subjectKeyVersion keyCommitment",
                "member_added", "subjectUserId role subjectKeys subjectKeyVersion",
                "member_role_set", "subjectUserId role subjectKeys subjectKeyVersion",
                "member_removed", "subjectUserId subjectKeys subjectKeyVersion",
                "member_keys_replaced", "subjectUserId subjectKeys subjectKeyVersion",
                "key_rotated", "keyCommitment checkpoint",
                "ownership_transferred", "subjectUserId subjectKeys subjectKeyVersion",
                "vault_deleted", "");
        private static final List<String> OPTIONAL_FIELDS = List.of("vaultKind", "subjectUserId", "role", "subjectKeys",
                "subjectKeyVersion", "keyCommitment", "checkpoint");

        private static boolean setsItsFields(Entry e) {
            List<String> set = List.of(SET_FIELDS.get(e.kind()).split(" "));
            return OPTIONAL_FIELDS.stream().allMatch(name -> e.has(name) == set.contains(name));
        }

        /** §7.2, the order of checks. */
        private String ruleReason(Entry e) {
            if (!setsItsFields(e)) return "unexpected_field";
            long expected = switch (e.kind()) {
                case "vault_created" -> 1;
                case "key_rotated" -> keyVersion + 1;
                default -> keyVersion;
            };
            if (e.keyVersion() != expected) return "wrong_key_version";
            boolean taken = !"personal".equals(kind) || List.of("vault_created", "member_keys_replaced", "key_rotated", "vault_deleted").contains(e.kind());
            if (!taken || !subjectFits(e)) return "invalid_entry";
            if (!hasRight(e)) return e.kind().equals("member_removed") && e.aboutItself() ? "no_owner" : "not_authorized";
            return newKeysReason(e);
        }

        /** §7.2 step 3. */
        private boolean subjectFits(Entry e) {
            Member subject = members.get(e.subject());
            boolean committed = subject != null && subject.version() == e.subjectVersion() && subject.digest().equals(e.subjectKeys());
            boolean itsOwnVersion = e.aboutItself() && e.authorVersion() == e.subjectVersion();
            return switch (e.kind()) {
                case "vault_created" -> itsOwnVersion && e.role() == OWNER;
                case "member_added" -> subject == null && e.role() < OWNER;
                case "member_removed" -> committed;
                case "member_role_set" -> committed && e.role() < OWNER && e.role() != subject.role();
                case "member_keys_replaced" -> itsOwnVersion && subject != null;
                case "ownership_transferred" -> committed && !e.aboutItself();
                case "key_rotated", "vault_deleted" -> true;
                default -> throw new IllegalStateException(e.kind());
            };
        }

        private int roleOf(String user) { return members.containsKey(user) ? members.get(user).role() : 0; }

        /** §7.2 step 4. */
        private boolean hasRight(Entry e) {
            int author = roleOf(e.author());
            int subject = roleOf(e.subject());
            return switch (e.kind()) {
                case "vault_created", "member_keys_replaced" -> true;
                case "member_added" -> author >= ADMIN && author > e.role();
                case "member_role_set" -> author >= ADMIN && author > subject && author > e.role();
                case "member_removed" -> e.aboutItself() ? author != OWNER : author >= ADMIN && author > subject;
                case "key_rotated" -> author >= ADMIN;
                case "ownership_transferred", "vault_deleted" -> author == OWNER;
                default -> throw new IllegalStateException(e.kind());
            };
        }

        /** §7.2 step 5. The trusted versions of a person are one chain (§5.2). */
        private String newKeysReason(Entry e) {
            boolean replaces = e.kind().equals("member_keys_replaced");
            if (!replaces && !e.kind().equals("member_added")) return null;
            long newest = highestVersion.getOrDefault(e.subject(), 0L);
            if (replaces && e.subjectVersion() <= newest) return "superseded_keys";
            Keys keys = trustedKeys(e.subject(), e.subjectVersion());
            if (keys == null || !keys.digest().equals(e.subjectKeys())) return "unverified_keys";
            return e.subjectVersion() < newest ? "superseded_keys" : null;
        }

        /** §7.5: the leaf list names each section once, in order, and gives the signed root. */
        private static String leavesReason(Entry e, List<Object> leaves) {
            if (!e.served().containsKey("checkpointLeaves")) throw new IllegalArgumentException("a checkpoint without its leaves");
            for (int i = 1; i < leaves.size(); i++) {
                if (compareSections(map(leaves.get(i - 1)), map(leaves.get(i))) >= 0) return "bad_checkpoint";
            }
            return rootOf(leaves).equals(e.checkpoint()) ? null : "bad_checkpoint";
        }

        private void apply(Entry e) {
            switch (e.kind()) {
                case "vault_created" -> {
                    kind = e.text("vaultKind", "");
                    commit(e, OWNER);
                }
                case "member_added", "member_role_set" -> commit(e, e.role());
                case "member_removed" -> members.remove(e.subject());
                case "member_keys_replaced" -> commit(e, roleOf(e.subject()));
                case "ownership_transferred" -> {
                    commit(e, OWNER);
                    members.computeIfPresent(e.author(), (user, m) -> new Member(ADMIN, m.version(), m.digest()));
                }
                case "vault_deleted" -> deleted = true;
                case "key_rotated" -> { }
                default -> throw new IllegalStateException(e.kind());
            }
            keyVersion = e.keyVersion();
            entries.add(e);
            hashes.add(str(e.served(), "entryHash"));
            membersAfter.add(new HashMap<>(members));
            states.add(state());
        }

        private void commit(Entry e, int role) {
            members.put(e.subject(), new Member(role, e.subjectVersion(), e.subjectKeys()));
            highestVersion.merge(e.subject(), e.subjectVersion(), Math::max);
        }

        /** §7.4: whether someone lost access, or replaced their keys, after the last rotation. */
        private boolean rotationDue() {
            for (Entry e : entries.reversed()) {
                if (e.kind().equals("key_rotated")) return false;
                if (e.kind().equals("member_removed") || e.kind().equals("member_keys_replaced")) return true;
                if (e.kind().equals("member_role_set") && e.role() == VIEWER
                        && membersAfter.get((int) e.seq() - 1).get(e.subject()).role() >= EDITOR) return true;
            }
            return false;
        }

        private Map<String, Object> state() {
            List<Object> memberList = new ArrayList<>();
            members.forEach((user, m) -> {
                Map<String, Object> member = new HashMap<>(Map.of("userId", user, "role", ROLES.get(m.role() - 1), "keyVersion", m.version()));
                memberList.add(member);
            });
            return Map.of("seq", (long) entries.size(), "vaultKind", kind, "deleted", deleted, "keyVersion", keyVersion,
                    "rotationDue", rotationDue(), "members", memberList);
        }
    }

    // -----------------------------------------------------------------------------------------
    // vault-log.json
    // -----------------------------------------------------------------------------------------

    private static final Map<String, Log> logs = new HashMap<>();

    private static Log log(String name) {
        Log log = logs.get(name);
        if (log == null) throw new IllegalArgumentException("no accepted log " + name);
        return log;
    }

    private static void verifyVaultLog(Map<String, Object> file) {
        check("enumerations", render(file.get("enumerations")),
                render(Map.of("role", codes(ROLES), "vaultKind", codes(VAULT_KINDS), "kind", codes(KINDS))));
        Map<String, String> commitments = new HashMap<>();
        each(file, "vaultKeys", v -> {
            keys(v, "vaultId", "keyVersion", "vaultKey");
            check("vault key as in kdf.json", str(v, "vaultKey"), hex(vaultKey(str(v, "vaultId"), num(v, "keyVersion"))));
            commitments.put(str(v, "vaultId") + num(v, "keyVersion"), commitment(bytes(v, "vaultKey"), str(v, "vaultId"), num(v, "keyVersion")));
        });

        Map<String, List<Object>> served = new HashMap<>();
        each(file, "logs", l -> {
            String name = str(keys(l, "name", "vaultId", "states", "entries"), "name");
            served.put(name, list(l, "entries"));
            Log log = new Log(str(l, "vaultId"), list(l, "entries").stream().map(VerifyVectors::map).toList());
            check(name, verdict(log), "accepted");
            if (log.reason != null) return;
            logs.put(name, log);
            check(name + " number of states", list(l, "states").size(), log.states.size());
            for (Entry e : log.entries) {
                String at = name + " #" + e.seq();
                check(at + " state", render(log.states.get((int) e.seq() - 1)), render(list(l, "states").get((int) e.seq() - 1)));
                verifyEntryBytes(at, e);
                if (e.has("keyCommitment")) check(at + " commitment", e.text("keyCommitment", ""), commitments.get(log.vaultId + e.keyVersion()));
            }
        });

        each(file, "negatives", n -> {
            String name = str(keys(n, "name", "reason", "failSeq", "log", "after", "entries", "note?"), "name");
            List<Map<String, Object>> entries = new ArrayList<>();
            for (Object e : served.get(str(n, "log")).subList(0, (int) num(n, "after"))) entries.add(map(e));
            for (Object e : list(n, "entries")) entries.add(map(e));
            check(name, verdict(new Log(log(str(n, "log")).vaultId, entries)), str(n, "reason") + " at " + num(n, "failSeq"));
            for (Object e : list(n, "entries")) verifyEntryBytes(name, Entry.of(map(e)));
        });

        Map<String, Object> acceptance = map(map(files.get("identity").get("requests")).get("vaultAcceptance"));
        check("the acceptance of identity.json names a head of `shared` (§9)", str(acceptance, "logHeadHash"),
                log("shared").hashes.get((int) num(acceptance, "logSeq") - 1));
    }

    private static String verdict(Log log) { return log.reason == null ? "accepted" : log.reason + " at " + log.failSeq; }

    /** The message is given exactly when it can be encoded; the leaves' bytes likewise. */
    private static void verifyEntryBytes(String name, Entry e) {
        if (refuses(e::message)) {
            check(name + " has no message", e.served().containsKey("message") || e.served().containsKey("fields") || e.served().containsKey("entryHash"), false);
        } else {
            check(name + " message", hex(e.message()), str(e.served(), "message"));
            check(name + " fields", hex(canonical(list(e.served(), "fields"))), str(e.served(), "message"));
        }
        if (!e.served().containsKey("checkpointLeaves")) return;
        for (Object o : list(e.served(), "checkpointLeaves")) {
            Map<String, Object> leaf = keys(map(o), "nodeId", "sectionName", "dataVersion", "writeHash", "leafData?");
            if (!refuses(() -> leafData(leaf))) check(name + " leaf", hex(leafData(leaf)), str(leaf, "leafData"));
        }
    }

    private static Map<String, Object> codes(List<String> names) {
        Map<String, Object> codes = new HashMap<>();
        for (String name : names) codes.put(name, names.indexOf(name) + 1L);
        return codes;
    }

    // -----------------------------------------------------------------------------------------
    // Checkpoints (§7.5), checkpoints.json
    // -----------------------------------------------------------------------------------------

    private static void verifyCheckpoints(Map<String, Object> file) {
        check("empty root", rootOf(List.of()), str(file, "emptyRoot"));
        each(file, "trees", t -> {
            String name = "tree of " + num(keys(t, "size", "root", "leaves"), "size");
            List<Object> leaves = list(t, "leaves");
            check(name + " size", (long) leaves.size(), num(t, "size"));
            check(name + " root", rootOf(leaves), str(t, "root"));
            for (int i = 0; i < leaves.size(); i++) {
                Map<String, Object> leaf = keys(map(leaves.get(i)), "nodeId", "sectionName", "dataVersion", "writeHash", "leafData", "leafHash");
                check(name + " leaf data " + i, hex(leafData(leaf)), str(leaf, "leafData"));
                check(name + " leaf hash " + i, hex(leafHash(leaf)), str(leaf, "leafHash"));
                if (i > 0) check(name + " order " + i, compareSections(map(leaves.get(i - 1)), leaf) < 0, true);
            }
        });

        Map<String, Object> order = keys(map(file.get("order")), "given", "ordered", "root");
        List<Object> sorted = new ArrayList<>(list(order, "given"));
        sorted.sort((a, b) -> compareSections(map(a), map(b)));
        check("order of leaves", sorted, list(order, "ordered"));
        check("root of ordered leaves", rootOf(sorted), str(order, "root"));

        each(file, "authorChecks", c -> {
            keys(c, "name", "last?", "headers", "ends", "marks", "endedNodes", "reason");
            check(str(c, "name"), turnsBackTime(c) ? "rollback" : null, c.get("reason"));
        });
    }

    /** §7.5: what an author compares before signing a checkpoint. */
    private static boolean turnsBackTime(Map<String, Object> c) {
        List<Map<String, Object>> headers = maps(c, "headers");
        List<Map<String, Object>> marks = maps(c, "marks");
        Map<String, Map<String, Object>> ends = new HashMap<>();
        for (Map<String, Object> end : maps(c, "ends")) ends.put(str(keys(end, "nodeId", "logSeq?"), "nodeId"), end);
        List<Map<String, Object>> leaves = List.of();
        long lastSeq = 0;
        if (c.containsKey("last")) {
            Map<String, Object> last = keys(map(c.get("last")), "seq", "leaves");
            leaves = maps(last, "leaves");
            lastSeq = num(last, "seq");
        }

        for (Map<String, Object> h : headers) {
            keys(h, "nodeId", "sectionName", "dataVersion", "logSeq", "deleted", "writeHash", "previousWriteHash?");
            Map<String, Object> leaf = ofSection(leaves, h);
            boolean isLeaf = leaf != null && num(leaf, "dataVersion") == num(h, "dataVersion") && str(leaf, "writeHash").equals(str(h, "writeHash"));
            if (num(h, "logSeq") >= lastSeq) {
                if (leaf != null && num(h, "dataVersion") <= num(leaf, "dataVersion")) return true;
            } else if (num(h, "deleted") == 1 ? leaf != null : !isLeaf) {
                return true;
            }
            Map<String, Object> mark = ofSection(marks, h);
            if (mark != null && orderReason(mark, h, num(h, "logSeq")) != null) return true;
            if (list(c, "endedNodes").contains(str(h, "nodeId"))) return true;
        }
        for (Map<String, Object> leaf : leaves) {
            Map<String, Object> end = ends.get(str(leaf, "nodeId"));
            if (end == null ? ofSection(headers, leaf) == null : end.containsKey("logSeq") && num(end, "logSeq") < lastSeq) return true;
        }
        for (Map<String, Object> mark : marks) {
            Map<String, Object> end = ends.get(str(mark, "nodeId"));
            // §8.5: a deletion older than a mark of the node does not stand, so it explains nothing.
            if (end == null ? ofSection(headers, mark) == null : end.containsKey("logSeq") && num(end, "logSeq") < num(mark, "logSeq")) return true;
        }
        return false;
    }

    private static Map<String, Object> ofSection(List<Map<String, Object>> items, Map<String, Object> section) {
        return items.stream().filter(i -> compareSections(i, section) == 0).findFirst().orElse(null);
    }

    private static byte[] leafData(Map<String, Object> leaf) {
        return new Canonical().uuid(str(leaf, "nodeId")).str(str(leaf, "sectionName")).u64(num(leaf, "dataVersion"))
                .key32(str(leaf, "writeHash")).bytes();
    }

    private static byte[] leafHash(Map<String, Object> leaf) { return sha256(concat(new byte[] {0}, leafData(leaf))); }

    private static String rootOf(List<Object> leaves) { return hex(treeHash(leaves.stream().map(l -> leafHash(map(l))).toList())); }

    /** RFC 6962 §2.1. */
    private static byte[] treeHash(List<byte[]> hashes) {
        if (hashes.isEmpty()) return sha256(new byte[0]);
        if (hashes.size() == 1) return hashes.getFirst();
        int k = Integer.highestOneBit(hashes.size() - 1);
        return sha256(concat(new byte[] {1}, treeHash(hashes.subList(0, k)), treeHash(hashes.subList(k, hashes.size()))));
    }

    private static int compareSections(Map<String, Object> a, Map<String, Object> b) {
        int byNode = Arrays.compareUnsigned(uuid(str(a, "nodeId")), uuid(str(b, "nodeId")));
        return byNode != 0 ? byNode : Arrays.compareUnsigned(utf8(str(a, "sectionName")), utf8(str(b, "sectionName")));
    }

    // -----------------------------------------------------------------------------------------
    // sections.json (§8)
    // -----------------------------------------------------------------------------------------

    private static final Map<String, Map<String, Object>> writes = new HashMap<>();
    private static final Map<String, Map<String, Object>> deletions = new HashMap<>();

    private static Map<String, Object> write(String name) {
        if (!writes.containsKey(name)) throw new IllegalArgumentException("no write " + name);
        return writes.get(name);
    }

    private static Map<String, Object> header(Map<String, Object> signed) { return map(signed.get("header")); }

    private static void verifySections(Map<String, Object> file) throws Exception {
        each(file, "writes", w -> {
            String name = str(keys(w, "name", "header", "fields", "message", "writeHash", "signature", "ciphertext?"), "name");
            Map<String, Object> h = keys(header(w), "vaultId", "nodeId", "sectionName", "vaultKeyVersion", "dataVersion", "deleted",
                    "logSeq", "logHeadHash", "previousWriteHash?", "writerUserId", "writerKeyVersion", "ciphertextHash?");
            writes.put(name, w);
            check(name + " message", hex(sectionWrite(h)), str(w, "message"));
            check(name + " fields", hex(canonical(list(w, "fields"))), str(w, "message"));
            check(name + " write hash", hex(sha256(sectionWrite(h))), str(w, "writeHash"));
            check(name + " has the ciphertext of its header", w.containsKey("ciphertext"), !absent(h, "ciphertextHash"));
            if (w.containsKey("ciphertext")) {
                byte[] ciphertext = bytes(w, "ciphertext");
                check(name + " ciphertext hash", hex(sha256(ciphertext)), str(h, "ciphertextHash"));
                check(name + " ciphertext is a format 1 blob of whole blocks", ciphertext[0] == 1 && ciphertext.length > 41 && (ciphertext.length - 41) % 256 == 0, true);
            }
        });

        each(file, "cases", c -> {
            keys(c, "log", "write", "reason");
            Map<String, Object> w = write(str(c, "write"));
            Log log = log(str(c, "log"));
            String name = str(c, "write") + " in " + str(c, "log");
            check(name + " vault", str(header(w), "vaultId"), log.vaultId);
            check(name, standing(log, w, str(w, "writeHash")), c.get("reason"));
        });

        Map<String, Object> s = keys(map(file.get("servedWithAnotherHash")), "log", "write", "servedWriteHash", "reason");
        check("served with another hash", standing(log(str(s, "log")), write(str(s, "write")), str(s, "servedWriteHash")), str(s, "reason"));

        each(file, "deletions", d -> {
            String name = str(keys(d, "name", "header", "fields", "message", "signature", "sections"), "name");
            Map<String, Object> h = keys(header(d), "vaultId", "nodeId", "logSeq", "logHeadHash", "sectionsDigest", "writerUserId", "writerKeyVersion");
            deletions.put(name, d);
            check(name + " message", hex(nodeDeletion(h)), str(d, "message"));
            check(name + " fields", hex(canonical(list(d, "fields"))), str(d, "message"));
            check(name + " sections digest", sectionsDigest(str(h, "nodeId"), maps(d, "sections")), str(h, "sectionsDigest"));
        });

        each(file, "deletionCases", c -> {
            keys(c, "log", "seq?", "deletion", "marks", "reason");
            Map<String, Object> d = Objects.requireNonNull(deletions.get(str(c, "deletion")), "no such deletion");
            Log log = log(str(c, "log"));
            if (c.containsKey("seq")) log = new Log(log.vaultId, log.entries.subList(0, (int) num(c, "seq")).stream().map(Entry::served).toList());
            String name = "deletion " + str(c, "deletion") + " in " + str(c, "log") + " with " + list(c, "marks").size() + " marks";
            check(name + " vault", str(header(d), "vaultId"), log.vaultId);
            check(name, deletionReason(log, d, maps(c, "marks")), c.get("reason"));
        });

        Set<String> opened = list(file, "contents").stream().map(c -> str(map(c), "write")).collect(Collectors.toSet());
        for (Map<String, Object> w : writes.values()) {
            Map<String, Object> h = header(w);
            if (!w.containsKey("ciphertext") || opened.contains(str(w, "name"))) continue;
            Opened content = open(log(str(w, "name").split("/")[0]), h, bytes(w, "ciphertext"),
                    List.of(hex(vaultKey(str(h, "vaultId"), num(h, "vaultKeyVersion")))));
            check(str(w, "name") + " opens", content.reason(), null);
        }

        each(file, "contents", c -> {
            keys(c, "log", "write", "vaultKeys", "ciphertext?", "reason", "contentUtf8?");
            Map<String, Object> w = write(str(c, "write"));
            String name = "content of " + str(c, "write") + ", " + c.get("reason");
            Log log = log(str(c, "log"));
            check(name + ": the write stands", standing(log, w, str(w, "writeHash")), null);
            Opened content = open(log, header(w), bytes(c.containsKey("ciphertext") ? c : w, "ciphertext"), list(c, "vaultKeys"));
            check(name, content.reason(), c.get("reason"));
            check(name + " text", content.content(), c.get("contentUtf8"));
        });

        each(file, "marks", m -> {
            keys(m, "seen", "next", "nextLogSeq?", "reason");
            Map<String, Object> seen = signedState(write(str(m, "seen")));
            Map<String, Object> next = signedState(write(str(m, "next")));
            String name = str(m, "next") + " after " + str(m, "seen");
            check(name + " same section", compareSections(seen, next), 0);
            check(name, orderReason(seen, next, m.containsKey("nextLogSeq") ? num(m, "nextLogSeq") : num(next, "logSeq")), m.get("reason"));
        });
    }

    /** A write's header with its hash. */
    private static Map<String, Object> signedState(Map<String, Object> write) {
        Map<String, Object> state = new HashMap<>(header(write));
        state.put("writeHash", str(write, "writeHash"));
        return state;
    }

    /** §8.2; refuses a field outside the range of its type. */
    private static byte[] sectionWrite(Map<String, Object> h) {
        return new Canonical().label("cloak/v1/section-write").uuid(str(h, "vaultId")).uuid(str(h, "nodeId")).str(str(h, "sectionName"))
                .u32(num(h, "vaultKeyVersion")).u64(num(h, "dataVersion")).flag(num(h, "deleted")).u64(num(h, "logSeq"))
                .key32(str(h, "logHeadHash")).key32((String) h.getOrDefault("previousWriteHash", ZERO)).uuid(str(h, "writerUserId"))
                .u32(num(h, "writerKeyVersion")).key32((String) h.getOrDefault("ciphertextHash", ZERO)).bytes();
    }

    /** §8.5. */
    private static byte[] nodeDeletion(Map<String, Object> h) {
        return new Canonical().label("cloak/v1/node-deletion").uuid(str(h, "vaultId")).uuid(str(h, "nodeId")).u64(num(h, "logSeq"))
                .key32(str(h, "logHeadHash")).key32(str(h, "sectionsDigest")).uuid(str(h, "writerUserId")).u32(num(h, "writerKeyVersion")).bytes();
    }

    /** §8.5, over sections that must all be of the node. */
    private static String sectionsDigest(String nodeId, List<Map<String, Object>> sections) {
        Canonical message = new Canonical();
        sections.stream().sorted(VerifyVectors::compareSections).forEach(s -> {
            keys(s, "nodeId", "sectionName", "dataVersion", "writeHash");
            if (!str(s, "nodeId").equals(nodeId)) throw new IllegalArgumentException("a section of another node");
            message.str(str(s, "sectionName")).u64(num(s, "dataVersion")).key32(str(s, "writeHash"));
        });
        return hex(sha256(message.bytes()));
    }

    /** §3: a digest is absent when it is left out or served as zero bytes. */
    private static boolean absent(Map<String, Object> h, String digest) { return ZERO.equals(h.getOrDefault(digest, ZERO)); }

    /** §8.4 rules 1 to 4: null when the write stands, else the first reason, in the order of the text. */
    private static String standing(Log log, Map<String, Object> write, String servedHash) {
        Map<String, Object> h = header(write);
        byte[] message;
        try {
            message = sectionWrite(h);
        } catch (IllegalArgumentException outOfRange) {
            return "malformed";
        }
        if (!SECTION_NAME.matcher(str(h, "sectionName")).matches()) return "malformed";
        String writeHash = hex(sha256(message));
        if (!writeHash.equals(servedHash)) return "bad_write_hash";
        if (log.deleted) return "vault_deleted";

        byte[] signature = bytes(write, "signature");
        String reason = headReason(log, h, message, signature);
        if (reason != null) return reason;
        if (num(h, "vaultKeyVersion") != log.entries.get((int) num(h, "logSeq") - 1).keyVersion()) return "wrong_key_version";
        boolean deletion = num(h, "deleted") == 1;
        if (deletion != absent(h, "ciphertextHash")) return "bad_deletion";
        reason = writerReason(log, h, message, signature);
        return reason != null ? reason : checkpointReason(log, h, writeHash, deletion);
    }

    /** §8.4 rule 1. */
    private static String headReason(Log log, Map<String, Object> h, byte[] message, byte[] signature) {
        long logSeq = num(h, "logSeq");
        if (logSeq < 1 || logSeq > log.entries.size()) return "not_a_head";
        if (log.hashes.get((int) logSeq - 1).equals(str(h, "logHeadHash"))) return null;
        Keys keys = trustedKeys(str(h, "writerUserId"), num(h, "writerKeyVersion"));
        return keys != null && signatureReason(keys.signing(), message, signature) == null ? "fork" : "bad_signature";
    }

    /** §8.4 rule 3. */
    private static String writerReason(Log log, Map<String, Object> h, byte[] message, byte[] signature) {
        Keys keys = trustedKeys(str(h, "writerUserId"), num(h, "writerKeyVersion"));
        Member member = log.membersAfter.get((int) num(h, "logSeq")).get(str(h, "writerUserId"));
        boolean editor = keys != null && member != null && member.role() >= EDITOR && member.version() == keys.version()
                && member.digest().equals(keys.digest());
        return editor ? signatureReason(keys.signing(), message, signature) : "not_an_editor";
    }

    /** §8.4 rule 4: the first checkpoint made after `logSeq` and the latest, or none. */
    private static List<List<Map<String, Object>>> checkpointsAfter(Log log, long logSeq) {
        List<Entry> after = log.entries.stream().filter(e -> e.seq() > logSeq && e.has("checkpoint")).toList();
        if (after.isEmpty()) return List.of();
        return List.of(maps(after.getFirst().served(), "checkpointLeaves"), maps(after.getLast().served(), "checkpointLeaves"));
    }

    private static String checkpointReason(Log log, Map<String, Object> h, String writeHash, boolean deletion) {
        long version = num(h, "dataVersion");
        boolean first = true;
        for (List<Map<String, Object>> leaves : checkpointsAfter(log, num(h, "logSeq"))) {
            Map<String, Object> leaf = ofSection(leaves, h);
            boolean newer = leaf != null && num(leaf, "dataVersion") > version;
            if (deletion) {
                if (leaf != null) return newer ? "rollback" : "not_in_checkpoint";
            } else if (leaf == null || num(leaf, "dataVersion") != version || !str(leaf, "writeHash").equals(writeHash)) {
                if (first) return "not_in_checkpoint";
                return leaf == null || newer ? "rollback" : "fork";
            }
            first = false;
        }
        return null;
    }

    /** §8.5: null when the deletion of a node stands on a device with these marks. */
    private static String deletionReason(Log log, Map<String, Object> deletion, List<Map<String, Object>> marks) {
        Map<String, Object> h = header(deletion);
        byte[] message;
        try {
            message = nodeDeletion(h);
        } catch (IllegalArgumentException outOfRange) {
            return "malformed";
        }
        if (log.deleted) return "vault_deleted";
        byte[] signature = bytes(deletion, "signature");
        String reason = headReason(log, h, message, signature);
        if (reason == null) reason = writerReason(log, h, message, signature);
        if (reason != null) return reason;
        for (List<Map<String, Object>> leaves : checkpointsAfter(log, num(h, "logSeq"))) {
            if (leaves.stream().anyMatch(l -> str(l, "nodeId").equals(str(h, "nodeId")))) return "not_in_checkpoint";
        }
        boolean older = marks.stream().anyMatch(m -> str(m, "nodeId").equals(str(h, "nodeId")) && num(m, "logSeq") > num(h, "logSeq"));
        return older ? "rollback" : null;
    }

    private record Opened(String reason, String content) {}

    /** §8.4: reads a write that stands with the vault keys the reader holds. */
    private static Opened open(Log log, Map<String, Object> h, byte[] ciphertext, List<Object> vaultKeys) throws Exception {
        if (!hex(sha256(ciphertext)).equals(str(h, "ciphertextHash"))) return new Opened("bad_ciphertext", null);
        long version = num(h, "vaultKeyVersion");
        String committed = log.entries.stream().filter(e -> e.has("keyCommitment") && e.keyVersion() == version).findFirst().orElseThrow()
                .text("keyCommitment", "");
        byte[] vaultKey = null;
        for (Object k : vaultKeys) {
            byte[] candidate = HexFormat.of().parseHex((String) k);
            if (commitment(candidate, log.vaultId, version).equals(committed)) vaultKey = candidate;
        }
        if (vaultKey == null) return new Opened("key_unavailable", null);
        byte[] padded = openBlob(contentKey(vaultKey, log.vaultId), contentAd(log.vaultId, str(h, "nodeId"), str(h, "sectionName"), version), ciphertext);
        if (padded == null) return new Opened("decryption_failed", null);
        byte[] content = unpad(padded);
        if (content == null) return new Opened("bad_padding", null);
        try {
            String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(content)).toString();
            Json.parse(text);
            return new Opened(null, text);
        } catch (CharacterCodingException | IllegalArgumentException notJson) {
            return new Opened("bad_content", null);
        }
    }

    /** §8.4 rule 5: a write, citing the head at [nextLogSeq], against the one the device has seen. */
    private static String orderReason(Map<String, Object> seen, Map<String, Object> next, long nextLogSeq) {
        long ahead = num(next, "dataVersion") - num(seen, "dataVersion");
        if (ahead < 0) return "rollback";
        if (ahead == 0) return str(next, "writeHash").equals(str(seen, "writeHash")) ? null : "fork";
        if (nextLogSeq < num(seen, "logSeq")) return "rollback";
        return ahead == 1 && !str(seen, "writeHash").equals(next.get("previousWriteHash")) ? "fork" : null;
    }

    // -----------------------------------------------------------------------------------------
    // User ids (§5.0)
    // -----------------------------------------------------------------------------------------

    private static boolean validHostUserId(String id) {
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(id)) return false;
        int length = utf8(id).length;
        return length >= 1 && length <= 255 && id.indexOf(0) < 0;
    }

    /** RFC 9562 §5.5. */
    private static String uuidV5(String namespace, byte[] name) {
        byte[] id = Arrays.copyOf(digest("SHA-1", concat(uuid(namespace), name)), 16);
        id[6] = (byte) (id[6] & 0x0f | 0x50);
        id[8] = (byte) (id[8] & 0x3f | 0x80);
        return hex(id).replaceFirst("(.{8})(.{4})(.{4})(.{4})(.{12})", "$1-$2-$3-$4-$5");
    }

    // -----------------------------------------------------------------------------------------
    // Canonical encoding (§3)
    // -----------------------------------------------------------------------------------------

    /** Every method refuses a value outside the range of its type with an IllegalArgumentException. */
    private static final class Canonical {
        private static final Pattern UUID = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");
        private static final Pattern BYTES32 = Pattern.compile("[0-9a-f]{64}");
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        Canonical label(String s) {
            require(s.startsWith("cloak/v1/"), "label");
            return str(s);
        }

        Canonical str(String s) {
            byte[] b = utf8(s);
            require(b.length <= 65_535, "str");
            out.write(b.length >> 8);
            out.write(b.length);
            out.writeBytes(b);
            return this;
        }

        Canonical u8(long v) { return unsigned(BigInteger.valueOf(v), 1); }

        Canonical flag(long v) {
            require(v == 0 || v == 1, "flag");
            return u8(v);
        }

        Canonical u32(long v) { return unsigned(BigInteger.valueOf(v), 4); }

        Canonical u64(long v) { return u64(BigInteger.valueOf(v)); }

        Canonical u64(BigInteger v) { return unsigned(v, 8); }

        private Canonical unsigned(BigInteger v, int size) {
            require(v.signum() >= 0 && v.bitLength() <= size * 8, "u" + size * 8);
            for (int i = size - 1; i >= 0; i--) out.write(v.shiftRight(i * 8).intValue());
            return this;
        }

        Canonical uuid(String id) {
            require(UUID.matcher(id).matches(), "uuid");
            return raw(VerifyVectors.uuid(id));
        }

        Canonical key32(String hex) {
            require(BYTES32.matcher(hex).matches(), "32 bytes");
            return raw(HexFormat.of().parseHex(hex));
        }

        Canonical raw(byte[] b) {
            out.writeBytes(b);
            return this;
        }

        byte[] bytes() { return out.toByteArray(); }

        private static void require(boolean condition, String type) {
            if (!condition) throw new IllegalArgumentException("not a " + type);
        }
    }

    private static byte[] canonical(List<Object> fields) {
        Canonical c = new Canonical();
        for (Object o : fields) {
            Map<String, Object> f = keys(map(o), "type", "value");
            switch (str(f, "type")) {
                case "label" -> c.label(str(f, "value"));
                case "str" -> c.str(str(f, "value"));
                case "u8" -> c.u8(num(f, "value"));
                case "flag" -> c.flag(num(f, "value"));
                case "u32" -> c.u32(num(f, "value"));
                case "u64" -> c.u64(new BigInteger(str(f, "value")));
                case "uuid" -> c.uuid(str(f, "value"));
                case "key32", "digest32" -> c.key32(str(f, "value"));
                default -> throw new IllegalArgumentException("unknown type " + f.get("type"));
            }
        }
        return c.bytes();
    }

    // -----------------------------------------------------------------------------------------
    // Primitives (§2)
    // -----------------------------------------------------------------------------------------

    private static byte[] hkdf(byte[] ikm, byte[] salt, String info, int length) throws Exception {
        HKDFParameterSpec.Builder extract = HKDFParameterSpec.ofExtract().addIKM(ikm);
        if (salt.length > 0) extract.addSalt(salt);
        return KDF.getInstance("HKDF-SHA256").deriveData(extract.thenExpand(utf8(info), length));
    }

    private static byte[] hmac(byte[] key, byte[] message) throws java.security.GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(message);
    }

    /** draft-irtf-cfrg-xchacha §2.3. */
    private static byte[] xchacha(int mode, byte[] key, byte[] nonce, byte[] ad, byte[] input) throws Exception {
        Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
        cipher.init(mode, new SecretKeySpec(hchacha20(key, Arrays.copyOf(nonce, 16)), "ChaCha20"),
                new IvParameterSpec(concat(new byte[4], Arrays.copyOfRange(nonce, 16, 24))));
        cipher.updateAAD(ad);
        return cipher.doFinal(input);
    }

    /** draft-irtf-cfrg-xchacha §2.2. */
    private static byte[] hchacha20(byte[] key, byte[] nonce) {
        int[] s = new int[16];
        ByteBuffer in = ByteBuffer.wrap(concat(utf8("expand 32-byte k"), key, nonce)).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 16; i++) s[i] = in.getInt();
        int[][] rounds = {{0, 4, 8, 12}, {1, 5, 9, 13}, {2, 6, 10, 14}, {3, 7, 11, 15},
                {0, 5, 10, 15}, {1, 6, 11, 12}, {2, 7, 8, 13}, {3, 4, 9, 14}};
        for (int i = 0; i < 10; i++) {
            for (int[] q : rounds) {
                int a = q[0], b = q[1], c = q[2], d = q[3];
                s[a] += s[b];
                s[d] = Integer.rotateLeft(s[d] ^ s[a], 16);
                s[c] += s[d];
                s[b] = Integer.rotateLeft(s[b] ^ s[c], 12);
                s[a] += s[b];
                s[d] = Integer.rotateLeft(s[d] ^ s[a], 8);
                s[c] += s[d];
                s[b] = Integer.rotateLeft(s[b] ^ s[c], 7);
            }
        }
        ByteBuffer out = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN);
        for (int i : new int[] {0, 1, 2, 3, 12, 13, 14, 15}) out.putInt(s[i]);
        return out.array();
    }

    private static PrivateKey x25519Private(byte[] key) throws java.security.GeneralSecurityException {
        return KeyFactory.getInstance("X25519").generatePrivate(
                new PKCS8EncodedKeySpec(concat(HexFormat.of().parseHex("302e020100300506032b656e04220420"), key)));
    }

    private static byte[] x25519(byte[] privateKey, byte[] publicKey) throws java.security.GeneralSecurityException {
        KeyAgreement agreement = KeyAgreement.getInstance("X25519");
        agreement.init(x25519Private(privateKey));
        agreement.doPhase(KeyFactory.getInstance("X25519").generatePublic(
                new X509EncodedKeySpec(concat(HexFormat.of().parseHex("302a300506032b656e032100"), publicKey))), true);
        return agreement.generateSecret();
    }

    private static byte[] basePoint() {
        byte[] u = new byte[32];
        u[0] = 9;
        return u;
    }

    private static byte[] sha256(byte[] b) { return digest("SHA-256", b); }

    private static byte[] digest(String algorithm, byte[] b) {
        try {
            return MessageDigest.getInstance(algorithm).digest(b);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Utilities
    // -----------------------------------------------------------------------------------------

    /** Strict UTF-8 (§3): a string with a lone surrogate is refused. */
    private static byte[] utf8(String s) {
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder().encode(java.nio.CharBuffer.wrap(s));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("not well-formed Unicode");
        }
    }

    private static boolean refuses(Body body) {
        try {
            body.run();
            return false;
        } catch (Exception e) {
            return true;
        }
    }

    private static byte[] uuid(String id) { return HexFormat.of().parseHex(id.replace("-", "")); }

    private static String hex(byte[] b) { return HexFormat.of().formatHex(b); }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) out.writeBytes(p);
        return out.toByteArray();
    }

    /** Refuses an object with a key not named here, or without one that is; `?` marks an optional key. */
    private static Map<String, Object> keys(Map<String, Object> object, String... names) {
        Set<String> unknown = new TreeSet<>(object.keySet());
        for (String name : names) {
            boolean optional = name.endsWith("?");
            boolean found = unknown.remove(optional ? name.substring(0, name.length() - 1) : name);
            if (!found && !optional) throw new IllegalStateException("missing key " + name);
        }
        if (!unknown.isEmpty()) throw new IllegalStateException("unknown keys " + unknown);
        return object;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) { return (Map<String, Object>) o; }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Map<String, Object> m, String key) {
        return (List<Object>) Objects.requireNonNull(m.get(key), key);
    }

    private static List<Map<String, Object>> maps(Map<String, Object> m, String key) {
        return list(m, key).stream().map(VerifyVectors::map).toList();
    }

    private static String str(Map<String, Object> m, String key) { return (String) Objects.requireNonNull(m.get(key), key); }

    private static long num(Map<String, Object> m, String key) { return (Long) Objects.requireNonNull(m.get(key), key); }

    private static byte[] bytes(Map<String, Object> m, String key) { return HexFormat.of().parseHex(str(m, key)); }

    /** A value as text with sorted keys and sorted lists, to compare objects whatever their order. */
    private static String render(Object value) {
        if (value instanceof Map<?, ?> m) {
            return m.entrySet().stream().map(e -> e.getKey() + ": " + render(e.getValue())).sorted().collect(Collectors.joining(", ", "{", "}"));
        }
        if (value instanceof List<?> l) return l.stream().map(VerifyVectors::render).sorted().collect(Collectors.joining(", ", "[", "]"));
        return String.valueOf(value);
    }

    /** A strict RFC 8259 reader; whole numbers become Long. */
    private static final class Json {
        private static final Pattern NUMBER = Pattern.compile("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?");
        private final String s;
        private int i;

        private Json(String s) { this.s = s; }

        static Object parse(String text) {
            Json json = new Json(text);
            Object value = json.value();
            json.space();
            if (json.i != text.length()) throw json.error();
            return value;
        }

        private Object value() {
            space();
            if (take("{")) return object();
            if (take("[")) return array();
            if (take("\"")) return string();
            if (take("true")) return true;
            if (take("false")) return false;
            if (take("null")) return null;
            var number = NUMBER.matcher(s).region(i, s.length());
            if (!number.lookingAt()) throw error();
            i = number.end();
            BigDecimal value = new BigDecimal(number.group());
            boolean whole = number.group(2) == null && number.group(3) == null && value.toBigInteger().bitLength() < 64;
            return whole ? (Object) value.longValueExact() : value;
        }

        private Map<String, Object> object() {
            Map<String, Object> object = new LinkedHashMap<>();
            space();
            if (take("}")) return object;
            do {
                space();
                expect("\"");
                String key = string();
                space();
                expect(":");
                if (object.containsKey(key)) throw error();
                object.put(key, value());
                space();
            } while (take(","));
            expect("}");
            return object;
        }

        private List<Object> array() {
            List<Object> array = new ArrayList<>();
            space();
            if (take("]")) return array;
            do {
                array.add(value());
                space();
            } while (take(","));
            expect("]");
            return array;
        }

        private String string() {
            StringBuilder out = new StringBuilder();
            while (true) {
                char c = next();
                if (c == '"') return out.toString();
                if (c < 0x20) throw error();
                if (c != '\\') {
                    out.append(c);
                    continue;
                }
                char escape = next();
                int plain = "\"\\/bfnrt".indexOf(escape);
                if (plain >= 0) {
                    out.append("\"\\/\b\f\n\r\t".charAt(plain));
                } else if (escape == 'u' && i + 4 <= s.length()) {
                    out.append((char) HexFormat.fromHexDigits(s, i, i + 4));
                    i += 4;
                } else {
                    throw error();
                }
            }
        }

        private char next() {
            if (i >= s.length()) throw error();
            return s.charAt(i++);
        }

        private void space() {
            while (i < s.length() && " \t\n\r".indexOf(s.charAt(i)) >= 0) i++;
        }

        private boolean take(String token) {
            if (!s.startsWith(token, i)) return false;
            i += token.length();
            return true;
        }

        private void expect(String token) {
            if (!take(token)) throw error();
        }

        private IllegalArgumentException error() { return new IllegalArgumentException("not JSON at " + i); }
    }
}
