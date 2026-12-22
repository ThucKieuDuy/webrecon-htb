package webrecon.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.Cookie;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Burp Suite Montoya extension exposing a localhost-only HTTP bridge
 * so WebRecon can automatically fetch the latest active session cookies
 * and Authorization tokens for a target host.
 */
public class CookieBridgeExtension implements BurpExtension {

    private static final String DEFAULT_HOST = "127.0.0.1";
    private static final int DEFAULT_PORT = 8899;

    private MontoyaApi api;
    private HttpServer server;
    private ExecutorService executor;

    @Override
    public void initialize(MontoyaApi montoyaApi) {
        this.api = montoyaApi;
        api.extension().setName("WebRecon Cookie Bridge");

        int port = resolveBridgePort();
        try {
            server = HttpServer.create(new InetSocketAddress(DEFAULT_HOST, port), 0);
            server.createContext("/health", new HealthHandler());
            server.createContext("/session", new SessionHandler());
            executor = Executors.newFixedThreadPool(4, runnable -> {
                Thread t = new Thread(runnable, "webrecon-cookie-bridge");
                t.setDaemon(true);
                return t;
            });
            server.setExecutor(executor);
            server.start();

            api.extension().registerUnloadingHandler(() -> {
                try {
                    if (server != null) {
                        server.stop(0);
                    }
                } catch (Exception ignored) {
                }
                if (executor != null) {
                    executor.shutdownNow();
                }
                api.logging().logToOutput("[WebRecon Cookie Bridge] HTTP server stopped.");
            });

            api.logging().logToOutput(
                "[WebRecon Cookie Bridge] Listening on http://" + DEFAULT_HOST + ":" + port
            );
        } catch (IOException e) {
            api.logging().logToError(
                "[WebRecon Cookie Bridge] Failed to bind http://" + DEFAULT_HOST + ":" + port,
                e
            );
        }
    }

    private int resolveBridgePort() {
        String envPort = System.getenv("BURP_BRIDGE_PORT");
        if (envPort != null && !envPort.isBlank()) {
            try {
                int parsed = Integer.parseInt(envPort.trim());
                if (parsed >= 1 && parsed <= 65535) {
                    return parsed;
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return DEFAULT_PORT;
    }

    private class HealthHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"method not allowed\"}");
                return;
            }
            sendJson(exchange, 200, "{\"status\":\"ok\",\"service\":\"webrecon-burp-bridge\"}");
        }
    }

    private class SessionHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"method not allowed\"}");
                return;
            }

            String hostParam = extractQueryParam(exchange.getRequestURI().getRawQuery(), "host");
            String targetHost = normalizeHostname(hostParam);
            if (targetHost.isEmpty()) {
                sendJson(exchange, 400, "{\"error\":\"missing host query parameter\"}");
                return;
            }

            SessionPayload payload = collectLatestSession(targetHost);
            sendJson(exchange, 200, payload.toJson());
        }
    }

    private SessionPayload collectLatestSession(String targetHost) {
        Map<String, String> setCookieMap = new LinkedHashMap<>();
        Map<String, String> jarCookieMap = new LinkedHashMap<>();
        Map<String, String> reqCookieMap = new LinkedHashMap<>();
        Set<String> deletedCookieNames = new HashSet<>();
        String latestAuth = "";

        // 1. Walk Proxy HTTP History from newest to oldest
        List<ProxyHttpRequestResponse> history = api.proxy().history();
        Instant now = Instant.now();

        for (int i = history.size() - 1; i >= 0; i--) {
            ProxyHttpRequestResponse item = history.get(i);
            HttpRequest req = item.request();
            String rawItemHost = (req != null && req.httpService() != null) ? req.httpService().host() : "";
            String itemHost = normalizeHostname(rawItemHost);
            if (!itemHost.equals(targetHost)) {
                continue;
            }

            if (item.hasResponse()) {
                HttpResponse resp = item.response();
                if (resp != null) {
                    for (HttpHeader hdr : resp.headers()) {
                        if ("Set-Cookie".equalsIgnoreCase(hdr.name())) {
                            processSetCookieHeader(
                                hdr.value(),
                                targetHost,
                                now,
                                setCookieMap,
                                deletedCookieNames
                            );
                        }
                    }
                }
            }

            if (req != null) {
                for (HttpHeader hdr : req.headers()) {
                    String hName = hdr.name();
                    String hVal = hdr.value() != null ? hdr.value().trim() : "";
                    if ("Authorization".equalsIgnoreCase(hName) && latestAuth.isEmpty() && !hVal.isEmpty()) {
                        latestAuth = hVal;
                    } else if ("Cookie".equalsIgnoreCase(hName) && !hVal.isEmpty()) {
                        processRequestCookieHeader(hVal, reqCookieMap, deletedCookieNames);
                    }
                }
            }
        }

        // 2. Cross-reference with Burp Cookie Jar for active domain/host cookies
        try {
            List<Cookie> jarCookies = api.http().cookieJar().cookies();
            for (Cookie c : jarCookies) {
                if (!cookieDomainMatches(c.domain(), targetHost)) {
                    continue;
                }
                Optional<ZonedDateTime> exp = c.expiration();
                if (exp.isPresent() && exp.get().toInstant().isBefore(now)) {
                    continue;
                }
                String cName = c.name() != null ? c.name().trim() : "";
                String cVal = c.value() != null ? c.value().trim() : "";
                if (cName.isEmpty() || cVal.isEmpty() || "deleted".equalsIgnoreCase(cVal)) {
                    continue;
                }
                if (!deletedCookieNames.contains(cName) && !jarCookieMap.containsKey(cName)) {
                    jarCookieMap.put(cName, cVal);
                }
            }
        } catch (Exception e) {
            api.logging().logToError("[WebRecon Cookie Bridge] CookieJar lookup warning: " + e.getMessage());
        }

        // Merge: Set-Cookie (newest) -> Cookie Jar -> Request Cookie fallback
        Map<String, String> merged = new LinkedHashMap<>();
        List<String> sources = new ArrayList<>();

        if (!setCookieMap.isEmpty()) {
            merged.putAll(setCookieMap);
            sources.add("set-cookie");
        }
        if (!jarCookieMap.isEmpty()) {
            boolean addedFromJar = false;
            for (Map.Entry<String, String> entry : jarCookieMap.entrySet()) {
                if (!merged.containsKey(entry.getKey())) {
                    merged.put(entry.getKey(), entry.getValue());
                    addedFromJar = true;
                }
            }
            if (addedFromJar || sources.isEmpty()) {
                sources.add("cookie_jar");
            }
        }
        if (!reqCookieMap.isEmpty()) {
            boolean addedFromReq = false;
            for (Map.Entry<String, String> entry : reqCookieMap.entrySet()) {
                if (!merged.containsKey(entry.getKey())) {
                    merged.put(entry.getKey(), entry.getValue());
                    addedFromReq = true;
                }
            }
            if (addedFromReq) {
                sources.add("request_cookie");
            }
        }
        if (!latestAuth.isEmpty()) {
            sources.add("authorization");
        }

        StringBuilder cookieHeader = new StringBuilder();
        List<String> cookieNames = new ArrayList<>();
        for (Map.Entry<String, String> entry : merged.entrySet()) {
            if (cookieHeader.length() > 0) {
                cookieHeader.append("; ");
            }
            cookieHeader.append(entry.getKey()).append("=").append(entry.getValue());
            cookieNames.add(entry.getKey());
        }

        boolean found = !merged.isEmpty() || !latestAuth.isEmpty();
        return new SessionPayload(
            targetHost,
            found,
            cookieHeader.toString(),
            latestAuth,
            cookieNames,
            String.join("+", sources)
        );
    }

    private static void processSetCookieHeader(
        String rawHeader,
        String targetHost,
        Instant now,
        Map<String, String> setCookieMap,
        Set<String> deletedCookieNames
    ) {
        if (rawHeader == null || rawHeader.isBlank()) {
            return;
        }
        String[] parts = rawHeader.split(";");
        if (parts.length == 0) {
            return;
        }
        String nameVal = parts[0].trim();
        int eqIdx = nameVal.indexOf('=');
        if (eqIdx <= 0) {
            return;
        }
        String name = nameVal.substring(0, eqIdx).trim();
        String value = nameVal.substring(eqIdx + 1).trim();
        if (name.isEmpty()) {
            return;
        }

        boolean isExpiredOrDeleted = value.isEmpty()
            || "\"\"".equals(value)
            || "deleted".equalsIgnoreCase(value);
        String domainAttr = null;

        for (int idx = 1; idx < parts.length; idx++) {
            String attr = parts[idx].trim();
            int attrEq = attr.indexOf('=');
            if (attrEq <= 0) {
                continue;
            }
            String attrKey = attr.substring(0, attrEq).trim().toLowerCase(Locale.ROOT);
            String attrVal = attr.substring(attrEq + 1).trim();

            if ("domain".equals(attrKey)) {
                domainAttr = attrVal;
            } else if ("max-age".equals(attrKey)) {
                try {
                    long maxAge = Long.parseLong(attrVal);
                    if (maxAge <= 0) {
                        isExpiredOrDeleted = true;
                    }
                } catch (NumberFormatException ignored) {
                }
            } else if ("expires".equals(attrKey)) {
                if (isPastHttpDate(attrVal, now)) {
                    isExpiredOrDeleted = true;
                }
            }
        }

        if (domainAttr != null && !domainAttr.isBlank() && !cookieDomainMatches(domainAttr, targetHost)) {
            return;
        }

        if (isExpiredOrDeleted) {
            if (!setCookieMap.containsKey(name)) {
                deletedCookieNames.add(name);
            }
            return;
        }

        if (!setCookieMap.containsKey(name) && !deletedCookieNames.contains(name)) {
            setCookieMap.put(name, value);
        }
    }

    private static void processRequestCookieHeader(
        String rawCookieHeader,
        Map<String, String> reqCookieMap,
        Set<String> deletedCookieNames
    ) {
        String[] pairs = rawCookieHeader.split(";");
        for (String pair : pairs) {
            String trimmed = pair.trim();
            int eqIdx = trimmed.indexOf('=');
            if (eqIdx <= 0) {
                continue;
            }
            String name = trimmed.substring(0, eqIdx).trim();
            String val = trimmed.substring(eqIdx + 1).trim();
            if (name.isEmpty() || val.isEmpty() || "deleted".equalsIgnoreCase(val)) {
                continue;
            }
            if (!reqCookieMap.containsKey(name) && !deletedCookieNames.contains(name)) {
                reqCookieMap.put(name, val);
            }
        }
    }

    private static boolean isPastHttpDate(String dateStr, Instant now) {
        if (dateStr == null || dateStr.isBlank()) {
            return false;
        }
        try {
            ZonedDateTime parsed = ZonedDateTime.parse(dateStr.trim(), DateTimeFormatter.RFC_1123_DATE_TIME);
            return parsed.toInstant().isBefore(now);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean cookieDomainMatches(String cookieDomain, String targetHost) {
        if (cookieDomain == null || cookieDomain.isBlank() || targetHost.isEmpty()) {
            return false;
        }
        String raw = cookieDomain.trim().toLowerCase(Locale.ROOT);
        boolean wildcard = raw.startsWith(".");
        String cleanDomain = wildcard ? raw.substring(1) : raw;
        if (cleanDomain.isEmpty()) {
            return false;
        }
        if (targetHost.equals(cleanDomain)) {
            return true;
        }
        return wildcard && targetHost.endsWith("." + cleanDomain);
    }

    private static String normalizeHostname(String rawHost) {
        if (rawHost == null) {
            return "";
        }
        String clean = rawHost.trim().toLowerCase(Locale.ROOT);
        if (clean.isEmpty()) {
            return "";
        }
        if (clean.startsWith("[") && clean.contains("]")) {
            int endBracket = clean.indexOf(']');
            return clean.substring(1, endBracket);
        }
        int colonIdx = clean.indexOf(':');
        if (colonIdx > 0) {
            clean = clean.substring(0, colonIdx);
        }
        return clean;
    }

    private static String extractQueryParam(String rawQuery, String key) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return "";
        }
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            String k = eq >= 0 ? pair.substring(0, eq) : pair;
            String decodedKey = URLDecoder.decode(k, StandardCharsets.UTF_8);
            if (key.equalsIgnoreCase(decodedKey)) {
                String v = eq >= 0 ? pair.substring(eq + 1) : "";
                return URLDecoder.decode(v, StandardCharsets.UTF_8);
            }
        }
        return "";
    }

    private static void sendJson(HttpExchange exchange, int status, String jsonBody) throws IOException {
        byte[] bytes = jsonBody.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String escapeJson(String input) {
        if (input == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(input.length() + 8);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '\\':
                    sb.append("\\\\");
                    break;
                case '"':
                    sb.append("\\\"");
                    break;
                case '\b':
                    sb.append("\\b");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    private static final class SessionPayload {
        final String host;
        final boolean found;
        final String cookie;
        final String authorization;
        final List<String> cookieNames;
        final String source;

        SessionPayload(
            String host,
            boolean found,
            String cookie,
            String authorization,
            List<String> cookieNames,
            String source
        ) {
            this.host = host;
            this.found = found;
            this.cookie = cookie;
            this.authorization = authorization;
            this.cookieNames = cookieNames;
            this.source = source;
        }

        String toJson() {
            StringBuilder namesJson = new StringBuilder("[");
            for (int i = 0; i < cookieNames.size(); i++) {
                if (i > 0) {
                    namesJson.append(", ");
                }
                namesJson.append("\"").append(escapeJson(cookieNames.get(i))).append("\"");
            }
            namesJson.append("]");

            return "{"
                + "\"host\": \"" + escapeJson(host) + "\", "
                + "\"found\": " + found + ", "
                + "\"cookie\": \"" + escapeJson(cookie) + "\", "
                + "\"authorization\": \"" + escapeJson(authorization) + "\", "
                + "\"cookie_names\": " + namesJson + ", "
                + "\"source\": \"" + escapeJson(source) + "\""
                + "}";
        }
    }
}
