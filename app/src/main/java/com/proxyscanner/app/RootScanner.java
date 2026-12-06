package com.proxyscanner.app;

import java.io.*;
import java.net.InetAddress;
import java.util.*;

/** Reads the phone's own socket table with root. */
public class RootScanner {
    public static class Conn {
        public final String host; public final int port, uid; public final boolean local;
        Conn(String h, int p, int u, boolean l) { host = h; port = p; uid = u; local = l; }
    }

    public static List<Conn> scan() throws Exception {
        Process pr = new ProcessBuilder("su", "-c", "cat /proc/net/tcp /proc/net/tcp6").redirectErrorStream(true).start();
        Map<String, Conn> found = new LinkedHashMap<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(pr.getInputStream()))) {
            String line;
            while ((line = r.readLine()) != null) {
                Conn c = parse(line);
                if (c != null) found.put(c.host + ":" + c.port, c);
            }
        }
        if (pr.waitFor() != 0) throw new IOException("Root permission denied");
        return new ArrayList<>(found.values());
    }

    static Conn parse(String line) {
        try {
            String[] f = line.trim().split("\\s+");
            if (f.length < 8 || !f[1].contains(":")) return null;
            boolean listen = f[3].equals("0A"), est = f[3].equals("01");
            if (!listen && !est) return null;
            String[] a = (listen ? f[1] : f[2]).split(":");
            InetAddress ip = address(a[0]);
            int port = Integer.parseInt(a[1], 16);
            String host = ip.getHostAddress();
            if (listen) {
                if (!ip.isLoopbackAddress() && !ip.isAnyLocalAddress()) return null;
                host = "127.0.0.1";
                if (ip instanceof java.net.Inet6Address && ip.isLoopbackAddress()) host = "::1";
            } else if (ip.isLoopbackAddress() || ip.isAnyLocalAddress()) return null;
            return new Conn(host, port, Integer.parseInt(f[7]), listen);
        } catch (Exception e) { return null; }
    }

    static InetAddress address(String hex) throws Exception {
        byte[] b = new byte[hex.length() / 2];
        for (int w = 0; w < b.length; w += 4)
            for (int i = 0; i < 4; i++)
                b[w + i] = (byte) Integer.parseInt(hex.substring((w + 3 - i) * 2, (w + 3 - i) * 2 + 2), 16);
        return InetAddress.getByAddress(b);
    }
}
