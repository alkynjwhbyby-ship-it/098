import com.sun.net.httpserver.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;

/** Nassem Server - تشغيل: java Server.java  (Java 17+) */
public class Server {
  static Path dir, fdir;
  static SecretKeySpec key;
  static byte[] passHash;
  static volatile boolean on = true;
  static final boolean OPEN = !env("OPEN_ACCESS", "true").equalsIgnoreCase("false"); // true = دخول بدون كلمة سر
  static volatile long lastErr = 0;
  static volatile int errs = 0;
  static final long START = System.currentTimeMillis();
  static final SecureRandom RND = new SecureRandom();
  static final Map<String, Long> sessions = new ConcurrentHashMap<>();
  static final Map<String, long[]> fails = new ConcurrentHashMap<>();
  static final List<String[]> tokens = new ArrayList<>(); // id,name,encToken,created
  static final List<String[]> files = new ArrayList<>();  // id,name,type,size,time
  static final List<String[]> chat = new ArrayList<>();   // role,content
  static final java.nio.charset.Charset U8 = StandardCharsets.UTF_8;

  static String env(String k, String d) { String v = System.getenv(k); return v == null || v.isBlank() ? d : v; }
  static String hex(int n) { byte[] b = new byte[n]; RND.nextBytes(b); StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x)); return s.toString(); }
  static byte[] sha(String s) throws Exception { return MessageDigest.getInstance("SHA-256").digest(s.getBytes(U8)); }
  static String clean(String s) { return s == null ? "" : s.replaceAll("[\\t\\r\\n]", " ").trim(); }

  public static void main(String[] a) throws Exception {
    int port = Integer.parseInt(env("PORT", "8080"));
    dir = Paths.get(env("DATA_DIR", "data"));
    fdir = dir.resolve("files");
    Files.createDirectories(fdir);
    String sk = System.getenv("SECRET_KEY");
    if (sk == null) {
      Path p = dir.resolve("secret.key");
      if (!Files.exists(p)) Files.writeString(p, hex(32));
      sk = Files.readString(p).trim();
    }
    key = new SecretKeySpec(sha(sk), "AES");
    passHash = sha(env("ADMIN_PASSWORD", "nassem"));
    load();
    HttpServer s = HttpServer.create(new InetSocketAddress(port), 0);
    s.setExecutor(Executors.newCachedThreadPool());
    s.createContext("/", Server::route);
    s.start();
    System.out.println("Nassem server running on port " + port);
  }

  // ---------- storage ----------
  static void load() throws IOException {
    for (String[] r : rows("tokens.tsv")) tokens.add(r);
    for (String[] r : rows("files.tsv")) files.add(r);
  }
  static List<String[]> rows(String f) throws IOException {
    List<String[]> o = new ArrayList<>();
    Path p = dir.resolve(f);
    if (Files.exists(p)) for (String l : Files.readAllLines(p)) if (!l.isBlank()) o.add(l.split("\t", -1));
    return o;
  }
  static synchronized void append(String f, String... c) throws IOException {
    Files.writeString(dir.resolve(f), String.join("\t", c) + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
  }
  static synchronized void saveTokens() throws IOException {
    StringBuilder sb = new StringBuilder();
    for (String[] t : tokens) sb.append(String.join("\t", t)).append("\n");
    Files.writeString(dir.resolve("tokens.tsv"), sb.toString());
  }

  // ---------- crypto (AES-256-CTR, IV عشوائي لكل ملف) ----------
  static Cipher cipher(int mode, byte[] iv) throws Exception {
    Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
    c.init(mode, key, new IvParameterSpec(iv));
    return c;
  }
  static String enc(String s) throws Exception {
    byte[] iv = new byte[16]; RND.nextBytes(iv);
    byte[] o = cipher(Cipher.ENCRYPT_MODE, iv).doFinal(s.getBytes(U8));
    byte[] r = new byte[16 + o.length];
    System.arraycopy(iv, 0, r, 0, 16); System.arraycopy(o, 0, r, 16, o.length);
    return Base64.getEncoder().encodeToString(r);
  }
  static String dec(String b) throws Exception {
    byte[] r = Base64.getDecoder().decode(b);
    return new String(cipher(Cipher.DECRYPT_MODE, Arrays.copyOf(r, 16)).doFinal(r, 16, r.length - 16), U8);
  }

  // ---------- JSON صغير ----------
  static String esc(String s) {
    StringBuilder b = new StringBuilder();
    for (char c : s.toCharArray()) {
      if (c == '"') b.append("\\\""); else if (c == '\\') b.append("\\\\");
      else if (c == '\n') b.append("\\n"); else if (c == '\r') b.append("\\r"); else if (c == '\t') b.append("\\t");
      else if (c < 32) b.append(String.format("\\u%04x", (int) c)); else b.append(c);
    }
    return b.toString();
  }
  static String str(String json, String k) {
    Matcher m = Pattern.compile("\"" + k + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(json);
    if (!m.find()) return null;
    String s = m.group(1); StringBuilder o = new StringBuilder();
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c != '\\') { o.append(c); continue; }
      char n = s.charAt(++i);
      switch (n) {
        case 'n': o.append('\n'); break; case 't': o.append('\t'); break; case 'r': o.append('\r'); break;
        case 'u': o.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16)); i += 4; break;
        default: o.append(n);
      }
    }
    return o.toString();
  }
  static String err(String m) { return "{\"error\":\"" + esc(m) + "\"}"; }
  static String body(HttpExchange x) throws IOException { return new String(x.getRequestBody().readNBytes(1 << 20), U8); }
  static String q(HttpExchange x, String k) throws Exception {
    String qs = x.getRequestURI().getRawQuery();
    if (qs != null) for (String p : qs.split("&")) { String[] kv = p.split("=", 2); if (kv[0].equals(k) && kv.length > 1) return URLDecoder.decode(kv[1], "UTF-8"); }
    return null;
  }
  static void send(HttpExchange x, int code, String json) throws IOException {
    byte[] b = json.getBytes(U8);
    x.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
    x.sendResponseHeaders(code, b.length);
    x.getResponseBody().write(b);
    x.close();
  }

  // ---------- auth ----------
  static boolean isSession(HttpExchange x) {
    String s = x.getRequestHeaders().getFirst("X-Session");
    Long exp = s == null ? null : sessions.get(s);
    return exp != null && exp > System.currentTimeMillis();
  }
  static boolean isToken(HttpExchange x) throws Exception {
    String t = x.getRequestHeaders().getFirst("X-Token");
    String au = x.getRequestHeaders().getFirst("Authorization");
    if (t == null && au != null && au.startsWith("Bearer ")) t = au.substring(7);
    if (t == null) return false;
    synchronized (tokens) { for (String[] r : tokens) if (MessageDigest.isEqual(dec(r[2]).getBytes(U8), t.getBytes(U8))) return true; }
    return false;
  }
  static void login(HttpExchange x) throws Exception {
    String ip = x.getRemoteAddress().getAddress().getHostAddress();
    long[] f = fails.computeIfAbsent(ip, k -> new long[2]);
    long now = System.currentTimeMillis();
    if (now < f[1]) { send(x, 429, err("محاولات كثيرة، انتظر 5 دقائق")); return; }
    String pw = str(body(x), "password");
    if (OPEN || (pw != null && MessageDigest.isEqual(sha(pw), passHash))) {
      f[0] = 0;
      String s = "s_" + hex(24);
      sessions.put(s, now + 12 * 3600_000L);
      send(x, 200, "{\"session\":\"" + s + "\"}");
    } else {
      if (++f[0] >= 5) { f[1] = now + 300_000; f[0] = 0; }
      Thread.sleep(600);
      send(x, 401, err("كلمة السر خطأ"));
    }
  }

  // ---------- routes ----------
  static void route(HttpExchange x) throws IOException {
    try {
      Headers h = x.getResponseHeaders();
      h.add("Access-Control-Allow-Origin", "*");
      h.add("Access-Control-Allow-Headers", "Content-Type,X-Session,X-Token,Authorization");
      h.add("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS");
      h.add("X-Content-Type-Options", "nosniff");
      String m = x.getRequestMethod(), p = x.getRequestURI().getPath();
      if (m.equals("OPTIONS")) { x.sendResponseHeaders(204, -1); x.close(); return; }
      if (p.equals("/") || p.equals("/index.html")) {
        byte[] b = Files.readAllBytes(Paths.get("index.html"));
        h.set("Content-Type", "text/html; charset=utf-8");
        x.sendResponseHeaders(200, b.length); x.getResponseBody().write(b); x.close(); return;
      }
      if (p.equals("/api/login") && m.equals("POST")) { login(x); return; }
      boolean admin = isSession(x);

      if (p.equals("/api/status")) {
        if (!admin) { send(x, 401, err("unauthorized")); return; }
        long bytes = 0; synchronized (files) { for (String[] f : files) bytes += Long.parseLong(f[3]); }
        String st = !on ? "stopped" : (!Files.isWritable(dir) || System.currentTimeMillis() - lastErr < 60_000) ? "degraded" : "active";
        send(x, 200, "{\"state\":\"" + st + "\",\"uptime\":" + (System.currentTimeMillis() - START) / 1000 + ",\"files\":" + files.size() + ",\"bytes\":" + bytes + ",\"tokens\":" + tokens.size() + ",\"errors\":" + errs + "}");
        return;
      }
      if (p.equals("/api/power") && m.equals("POST")) {
        if (!admin) { send(x, 401, err("unauthorized")); return; }
        on = Pattern.compile("\"on\"\\s*:\\s*true").matcher(body(x)).find();
        send(x, 200, "{\"on\":" + on + "}"); return;
      }
      if (p.startsWith("/api/tokens")) {
        if (!admin) { send(x, 401, err("unauthorized")); return; }
        if (m.equals("GET")) {
          StringBuilder sb = new StringBuilder("[");
          synchronized (tokens) { for (String[] t : tokens) { if (sb.length() > 1) sb.append(","); sb.append("{\"id\":\"" + t[0] + "\",\"name\":\"" + esc(t[1]) + "\",\"token\":\"" + dec(t[2]) + "\",\"created\":" + t[3] + "}"); } }
          send(x, 200, sb.append("]").toString()); return;
        }
        if (m.equals("POST")) {
          String name = clean(str(body(x), "name")); if (name.isEmpty()) name = "تطبيق بدون اسم";
          String id = hex(6), tk = "nsm_" + hex(32);
          String[] row = {id, name, enc(tk), String.valueOf(System.currentTimeMillis())};
          synchronized (tokens) { tokens.add(row); saveTokens(); }
          send(x, 200, "{\"id\":\"" + id + "\",\"name\":\"" + esc(name) + "\",\"token\":\"" + tk + "\"}"); return;
        }
        if (m.equals("DELETE")) {
          String id = q(x, "id");
          synchronized (tokens) { tokens.removeIf(t -> t[0].equals(id)); saveTokens(); }
          send(x, 200, "{\"deleted\":true}"); return;
        }
      }
      if (p.startsWith("/api/ai")) {
        if (!admin) { send(x, 401, err("unauthorized")); return; }
        if (!on) { send(x, 503, err("السيرفر متوقف")); return; }
        send(x, 200, "{\"reply\":\"" + esc(ai(str(body(x), "message"))) + "\"}"); return;
      }
      if (p.startsWith("/api/files")) {
        if (!admin && !isToken(x)) { send(x, 401, err("unauthorized")); return; }
        if (!on) { send(x, 503, err("السيرفر متوقف")); return; }
        files(x, m, p); return;
      }
      send(x, 404, err("not found"));
    } catch (Exception e) {
      errs++; lastErr = System.currentTimeMillis(); e.printStackTrace();
      try { send(x, 500, err("server error")); } catch (Exception ignore) {}
    }
  }

  // ---------- files (لا يوجد أي endpoint للحذف) ----------
  static void files(HttpExchange x, String m, String p) throws Exception {
    if (m.equals("GET") && p.equals("/api/files")) {
      StringBuilder sb = new StringBuilder("[");
      synchronized (files) { for (String[] f : files) { if (sb.length() > 1) sb.append(","); sb.append("{\"id\":\"" + f[0] + "\",\"name\":\"" + esc(f[1]) + "\",\"type\":\"" + esc(f[2]) + "\",\"size\":" + f[3] + ",\"time\":" + f[4] + "}"); } }
      send(x, 200, sb.append("]").toString()); return;
    }
    if (m.equals("POST") && p.equals("/api/files")) {
      String name = clean(q(x, "name")); if (name.isEmpty()) name = "file";
      String type = clean(q(x, "type")); if (type.isEmpty()) type = "application/octet-stream";
      String id = hex(12);
      byte[] iv = new byte[16]; RND.nextBytes(iv);
      long n;
      try (OutputStream o = Files.newOutputStream(fdir.resolve(id + ".bin")); ) {
        o.write(iv);
        CipherOutputStream co = new CipherOutputStream(o, cipher(Cipher.ENCRYPT_MODE, iv));
        n = x.getRequestBody().transferTo(co);
        co.flush(); co.close();
      }
      String[] row = {id, name, type, String.valueOf(n), String.valueOf(System.currentTimeMillis())};
      synchronized (files) { files.add(row); append("files.tsv", row); }
      send(x, 200, "{\"id\":\"" + id + "\",\"size\":" + n + "}"); return;
    }
    if (m.equals("GET") && p.startsWith("/api/files/")) {
      String id = p.substring(11);
      String[] meta = null;
      synchronized (files) { for (String[] f : files) if (f[0].equals(id)) meta = f; }
      if (meta == null) { send(x, 404, err("not found")); return; }
      try (InputStream in = Files.newInputStream(fdir.resolve(id + ".bin"))) {
        byte[] iv = in.readNBytes(16);
        x.getResponseHeaders().set("Content-Type", meta[2]);
        x.getResponseHeaders().set("Content-Length", meta[3]);
        x.sendResponseHeaders(200, Long.parseLong(meta[3]));
        new CipherInputStream(in, cipher(Cipher.DECRYPT_MODE, iv)).transferTo(x.getResponseBody());
      }
      x.close(); return;
    }
    send(x, 404, err("not found"));
  }

  // ---------- الذكاء الاصطناعي ----------
  static String notes() throws Exception {
    Path p = dir.resolve("ai_notes.txt");
    StringBuilder sb = new StringBuilder();
    if (Files.exists(p)) for (String l : Files.readAllLines(p)) if (!l.isBlank()) sb.append("- ").append(dec(l)).append("\n");
    return sb.toString();
  }
  static synchronized String ai(String msg) throws Exception {
    if (msg == null || msg.isBlank()) return "اكتب رسالة.";
    String ak = System.getenv("ANTHROPIC_API_KEY");
    if (ak == null) return "مفتاح ANTHROPIC_API_KEY غير مضبوط على السيرفر.";
    if (msg.startsWith("احفظ:")) {
      Files.writeString(dir.resolve("ai_notes.txt"), enc(msg.substring(5).trim()) + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
      return "تم الحفظ في ذاكرة السيرفر ✅";
    }
    chat.add(new String[]{"user", msg});
    while (chat.size() > 20) chat.remove(0);
    while (!chat.get(0)[0].equals("user")) chat.remove(0);
    StringBuilder ms = new StringBuilder("[");
    for (String[] c : chat) { if (ms.length() > 1) ms.append(","); ms.append("{\"role\":\"" + c[0] + "\",\"content\":\"" + esc(c[1]) + "\"}"); }
    ms.append("]");
    String sys = "أنت مساعد ذكاء اصطناعي داخل لوحة تحكم سيرفر خاص باسم Nassem. تكلم بالعربية بلهجة مصرية بسيطة. الملفات المخزنة: " + files.size() + ". ملاحظات وأوامر المالك المحفوظة:\n" + notes();
    String req = "{\"model\":\"" + env("AI_MODEL", "claude-sonnet-5-5") + "\",\"max_tokens\":1000,\"system\":\"" + esc(sys) + "\",\"messages\":" + ms + "}";
    HttpResponse<String> r = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("https://api.anthropic.com/v1/messages"))
        .header("x-api-key", ak).header("anthropic-version", "2023-06-01").header("content-type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(req, U8)).build(), HttpResponse.BodyHandlers.ofString(U8));
    String t = str(r.body(), "text");
    if (r.statusCode() != 200 || t == null) { chat.remove(chat.size() - 1); return "خطأ من خدمة الذكاء الاصطناعي (" + r.statusCode() + ")"; }
    chat.add(new String[]{"assistant", t});
    return t;
  }
}
