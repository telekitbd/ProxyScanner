package com.proxyscanner.app;

import java.io.*;
import java.net.*;
import java.util.Base64;
import javax.net.ssl.*;

/** Detects SOCKS5 / SOCKS4 / HTTP proxies. VALID = a real TLS handshake worked through it. */
public class ProxyChecker {
    static String TARGET = "example.com";
    static final int TIMEOUT = 5000;

    public static class Result {
        public String type = "-", status = "DEAD"; public long ms = -1;
        Result() {}
        Result(String t, String s, long m) { type = t; status = s; ms = m; }
    }

    interface Probe { String run(Socket s) throws Exception; }

    public static Result check(String host, int port) {
        Probe[] probes = { ProxyChecker::socks5, ProxyChecker::socks4, ProxyChecker::http };
        String[] names = { "SOCKS5", "SOCKS4", "HTTP" };
        Result auth = null;
        for (int i = 0; i < probes.length; i++) {
            try (Socket s = new Socket()) {
                long t = System.currentTimeMillis();
                s.connect(new InetSocketAddress(host, port), TIMEOUT);
                s.setSoTimeout(TIMEOUT);
                String r = probes[i].run(s);
                if ("OK".equals(r)) {
                    verify(s);
                    return new Result(names[i], "VALID", System.currentTimeMillis() - t);
                }
                if ("AUTH".equals(r) && auth == null) auth = new Result(names[i], "AUTH", -1);
            } catch (Exception ignored) { }
        }
        return auth != null ? auth : new Result();
    }

    /** Tries one proxy type with a supplied username/password. VALID only if the credentials
     *  were accepted AND a real TLS handshake then worked through the tunnel. */
    public static Result checkAuth(String host, int port, String type, String user, String pass) {
        try (Socket s = new Socket()) {
            long t = System.currentTimeMillis();
            s.connect(new InetSocketAddress(host, port), TIMEOUT);
            s.setSoTimeout(TIMEOUT);
            String r;
            switch (type) {
                case "SOCKS5": r = socks5Auth(s, user, pass); break;
                case "SOCKS4": r = socks4(s, user); break;
                case "HTTP": r = httpAuth(s, user, pass); break;
                default: r = "NO";
            }
            if ("OK".equals(r)) {
                verify(s);
                return new Result(type, "VALID", System.currentTimeMillis() - t);
            }
            return new Result(type, "INVALID", -1);
        } catch (Exception e) {
            return new Result(type, "INVALID", -1);
        }
    }

    /** Median time (ms) of up to 3 full round trips through the proxy; -1 if all fail.
     *  user == null means no login. */
    public static long latency(String host, int port, String type, String user, String pass) {
        long[] times = new long[3];
        int n = 0;
        for (int k = 0; k < 3; k++) {
            try (Socket s = new Socket()) {
                long t = System.nanoTime();
                s.connect(new InetSocketAddress(host, port), TIMEOUT);
                s.setSoTimeout(TIMEOUT);
                String r;
                if (type.equals("TCP")) { // only time the connection (login needed / unknown type)
                    times[n++] = (System.nanoTime() - t) / 1000000;
                    continue;
                }
                if (type.equals("SOCKS5")) r = user == null ? socks5(s) : socks5Auth(s, user, pass);
                else if (type.equals("SOCKS4")) r = socks4(s, user == null ? "" : user);
                else r = user == null ? http(s) : httpAuth(s, user, pass);
                if ("OK".equals(r)) {
                    verify(s);
                    times[n++] = (System.nanoTime() - t) / 1000000;
                }
            } catch (Exception ignored) { }
            if (k == 0 && n == 0) break; // dead proxy: don't wait for more timeouts
        }
        if (n == 0) return -1;
        java.util.Arrays.sort(times, 0, n);
        return n == 2 ? (times[0] + times[1]) / 2 : times[n / 2];
    }

    static void verify(Socket s) throws Exception {
        SSLSocket tls = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(s, TARGET, 443, true);
        SSLParameters p = tls.getSSLParameters();
        p.setEndpointIdentificationAlgorithm("HTTPS");
        tls.setSSLParameters(p);
        tls.startHandshake();
    }

    static String socks5(Socket s) throws Exception {
        DataInputStream in = new DataInputStream(s.getInputStream());
        OutputStream out = s.getOutputStream();
        out.write(new byte[]{5, 2, 0, 2});
        if (in.readUnsignedByte() != 5) return "NO";
        int method = in.readUnsignedByte();
        if (method == 2) return "AUTH";
        if (method != 0) return "NO";
        byte[] h = TARGET.getBytes("US-ASCII");
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(new byte[]{5, 1, 0, 3, (byte) h.length});
        b.write(h); b.write(1); b.write(0xBB);
        out.write(b.toByteArray());
        byte[] head = new byte[4];
        in.readFully(head);
        if (head[1] != 0) return "NO";
        int len = head[3] == 1 ? 4 : head[3] == 4 ? 16 : in.readUnsignedByte();
        in.readFully(new byte[len + 2]);
        return "OK";
    }

    static String socks5Auth(Socket s, String user, String pass) throws Exception {
        DataInputStream in = new DataInputStream(s.getInputStream());
        OutputStream out = s.getOutputStream();
        out.write(new byte[]{5, 1, 2});
        if (in.readUnsignedByte() != 5) return "NO";
        if (in.readUnsignedByte() != 2) return "NO";
        byte[] u = user.getBytes("UTF-8"), p = pass.getBytes("UTF-8");
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(1); b.write(u.length); b.write(u); b.write(p.length); b.write(p);
        out.write(b.toByteArray());
        if (in.readUnsignedByte() != 1) return "NO";
        if (in.readUnsignedByte() != 0) return "NO";
        byte[] h = TARGET.getBytes("US-ASCII");
        b = new ByteArrayOutputStream();
        b.write(new byte[]{5, 1, 0, 3, (byte) h.length});
        b.write(h); b.write(1); b.write(0xBB);
        out.write(b.toByteArray());
        byte[] head = new byte[4];
        in.readFully(head);
        if (head[1] != 0) return "NO";
        int len = head[3] == 1 ? 4 : head[3] == 4 ? 16 : in.readUnsignedByte();
        in.readFully(new byte[len + 2]);
        return "OK";
    }

    static String socks4(Socket s) throws Exception { return socks4(s, ""); }

    static String socks4(Socket s, String userid) throws Exception {
        byte[] ip = null;
        for (InetAddress a : InetAddress.getAllByName(TARGET))
            if (a instanceof Inet4Address) { ip = a.getAddress(); break; }
        if (ip == null) return "NO";
        byte[] id = userid.getBytes("US-ASCII");
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(new byte[]{4, 1, 1, (byte) 0xBB}); b.write(ip); b.write(id); b.write(0);
        s.getOutputStream().write(b.toByteArray());
        byte[] r = new byte[8];
        new DataInputStream(s.getInputStream()).readFully(r);
        return r[0] == 0 && r[1] == 90 ? "OK" : "NO";
    }

    static String httpAuth(Socket s, String user, String pass) throws Exception {
        String cred = Base64.getEncoder().encodeToString((user + ":" + pass).getBytes("UTF-8"));
        s.getOutputStream().write(("CONNECT " + TARGET + ":443 HTTP/1.1\r\nHost: " + TARGET + ":443\r\n"
                + "Proxy-Authorization: Basic " + cred + "\r\n\r\n").getBytes("US-ASCII"));
        return readHttpStatus(s.getInputStream());
    }

    static String http(Socket s) throws Exception {
        s.getOutputStream().write(("CONNECT " + TARGET + ":443 HTTP/1.1\r\nHost: " + TARGET + ":443\r\n\r\n").getBytes("US-ASCII"));
        return readHttpStatus(s.getInputStream());
    }

    static String readHttpStatus(InputStream in) throws Exception {
        StringBuilder sb = new StringBuilder();
        int c;
        while (sb.length() < 8192 && (c = in.read()) != -1) {
            sb.append((char) c);
            if (sb.toString().endsWith("\r\n\r\n")) break;
        }
        String[] first = sb.toString().split("\r\n", 2)[0].split(" ");
        if (first.length < 2 || !first[0].startsWith("HTTP/")) return "NO";
        return first[1].equals("200") ? "OK" : first[1].equals("407") ? "AUTH" : "NO";
    }
}
