package gg.centralcorp.authguard.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Small, strict, zero-dependency RFC 8259 JSON parser and serializer (Java 8+).
 */
public final class MiniJson {

    private static final int MAX_DEPTH = 64;

    private MiniJson() {
    }

    public static Object parse(String json) {
        if (json == null) {
            throw new IllegalArgumentException("JSON input must not be null");
        }
        Parser parser = new Parser(json);
        parser.skipWhitespace();
        Object value = parser.parseValue(0);
        parser.skipWhitespace();
        if (!parser.isAtEnd()) {
            throw parser.error("Unexpected trailing content");
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String json) {
        Object value = parse(json);
        if (!(value instanceof Map)) {
            throw new IllegalArgumentException("Expected JSON object");
        }
        return (Map<String, Object>) value;
    }

    public static String stringify(Object value) {
        StringBuilder sb = new StringBuilder();
        writeValue(value, sb, 0);
        return sb.toString();
    }

    public static String getString(Map<String, Object> map, String key) {
        Object val = map.get(key);
        return val instanceof String ? (String) val : null;
    }

    public static String getStringOrDefault(Map<String, Object> map, String key, String defaultValue) {
        Object val = map.get(key);
        return val instanceof String ? (String) val : defaultValue;
    }

    public static Long getLong(Map<String, Object> map, String key) {
        Object val = map.get(key);
        if (val instanceof Long) {
            return (Long) val;
        }
        if (val instanceof Integer) {
            return ((Integer) val).longValue();
        }
        if (val instanceof Number) {
            double d = ((Number) val).doubleValue();
            if (Double.isFinite(d) && d == Math.rint(d) && d >= Long.MIN_VALUE && d <= Long.MAX_VALUE) {
                return (long) d;
            }
        }
        return null;
    }

    public static long getLongOrDefault(Map<String, Object> map, String key, long defaultValue) {
        Long val = getLong(map, key);
        return val != null ? val : defaultValue;
    }

    public static Boolean getBoolean(Map<String, Object> map, String key) {
        Object val = map.get(key);
        return val instanceof Boolean ? (Boolean) val : null;
    }

    public static boolean getBooleanOrDefault(Map<String, Object> map, String key, boolean defaultValue) {
        Boolean val = getBoolean(map, key);
        return val != null ? val : defaultValue;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> getArray(Map<String, Object> map, String key) {
        Object val = map.get(key);
        return val instanceof List ? (List<Object>) val : null;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> getObject(Map<String, Object> map, String key) {
        Object val = map.get(key);
        return val instanceof Map ? (Map<String, Object>) val : null;
    }

    @SuppressWarnings("unchecked")
    private static void writeValue(Object value, StringBuilder sb, int depth) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("JSON nesting depth exceeded");
        }
        if (value == null) {
            sb.append("null");
        } else if (value instanceof String) {
            writeString((String) value, sb);
        } else if (value instanceof Boolean) {
            sb.append(((Boolean) value) ? "true" : "false");
        } else if (value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte) {
            sb.append(value.toString());
        } else if (value instanceof Number) {
            double d = ((Number) value).doubleValue();
            if (!Double.isFinite(d)) {
                throw new IllegalArgumentException("Cannot serialize non-finite JSON number: " + value);
            }
            sb.append(value.toString());
        } else if (value instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if (!(entry.getKey() instanceof String)) {
                    throw new IllegalArgumentException("JSON object keys must be strings");
                }
                if (!first) {
                    sb.append(',');
                }
                first = false;
                writeString((String) entry.getKey(), sb);
                sb.append(':');
                writeValue(entry.getValue(), sb, depth + 1);
            }
            sb.append('}');
        } else if (value instanceof Iterable) {
            sb.append('[');
            boolean first = true;
            for (Object item : (Iterable<?>) value) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                writeValue(item, sb, depth + 1);
            }
            sb.append(']');
        } else {
            throw new IllegalArgumentException("Unsupported JSON value type: " + value.getClass().getName());
        }
    }

    private static void writeString(String value, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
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
                    break;
            }
        }
        sb.append('"');
    }

    private static final class Parser {
        private final String input;
        private final int length;
        private int pos;

        Parser(String input) {
            this.input = input;
            this.length = input.length();
            this.pos = 0;
        }

        boolean isAtEnd() {
            return pos >= length;
        }

        void skipWhitespace() {
            while (pos < length) {
                char c = input.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        Object parseValue(int depth) {
            if (depth > MAX_DEPTH) {
                throw error("Maximum JSON nesting depth exceeded");
            }
            skipWhitespace();
            if (isAtEnd()) {
                throw error("Unexpected end of JSON input");
            }
            char c = input.charAt(pos);
            switch (c) {
                case '{':
                    return parseObjectValue(depth + 1);
                case '[':
                    return parseArrayValue(depth + 1);
                case '"':
                    return parseString();
                case 't':
                    expectLiteral("true");
                    return Boolean.TRUE;
                case 'f':
                    expectLiteral("false");
                    return Boolean.FALSE;
                case 'n':
                    expectLiteral("null");
                    return null;
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        return parseNumber();
                    }
                    throw error("Unexpected character '" + c + "'");
            }
        }

        private Map<String, Object> parseObjectValue(int depth) {
            pos++; // consume '{'
            Map<String, Object> map = new LinkedHashMap<String, Object>();
            skipWhitespace();
            if (!isAtEnd() && input.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                if (isAtEnd() || input.charAt(pos) != '"') {
                    throw error("Expected string key in object");
                }
                String key = parseString();
                skipWhitespace();
                if (isAtEnd() || input.charAt(pos) != ':') {
                    throw error("Expected ':' after object key");
                }
                pos++;
                Object value = parseValue(depth);
                map.put(key, value);
                skipWhitespace();
                if (isAtEnd()) {
                    throw error("Unterminated JSON object");
                }
                char c = input.charAt(pos++);
                if (c == '}') {
                    return map;
                }
                if (c != ',') {
                    throw error("Expected ',' or '}' in object");
                }
            }
        }

        private List<Object> parseArrayValue(int depth) {
            pos++; // consume '['
            List<Object> list = new ArrayList<Object>();
            skipWhitespace();
            if (!isAtEnd() && input.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (true) {
                list.add(parseValue(depth));
                skipWhitespace();
                if (isAtEnd()) {
                    throw error("Unterminated JSON array");
                }
                char c = input.charAt(pos++);
                if (c == ']') {
                    return list;
                }
                if (c != ',') {
                    throw error("Expected ',' or ']' in array");
                }
            }
        }

        private String parseString() {
            pos++; // consume opening '"'
            StringBuilder sb = new StringBuilder();
            while (pos < length) {
                char c = input.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw error("Unescaped control character in string");
                }
                if (c == '\\') {
                    if (isAtEnd()) {
                        throw error("Unterminated escape sequence");
                    }
                    char esc = input.charAt(pos++);
                    switch (esc) {
                        case '"':
                            sb.append('"');
                            break;
                        case '\\':
                            sb.append('\\');
                            break;
                        case '/':
                            sb.append('/');
                            break;
                        case 'b':
                            sb.append('\b');
                            break;
                        case 'f':
                            sb.append('\f');
                            break;
                        case 'n':
                            sb.append('\n');
                            break;
                        case 'r':
                            sb.append('\r');
                            break;
                        case 't':
                            sb.append('\t');
                            break;
                        case 'u':
                            sb.append(parseHexUnicode());
                            break;
                        default:
                            throw error("Invalid escape sequence '\\" + esc + "'");
                    }
                } else {
                    sb.append(c);
                }
            }
            throw error("Unterminated JSON string");
        }

        private char parseHexUnicode() {
            if (pos + 4 > length) {
                throw error("Incomplete \\uXXXX escape sequence");
            }
            int code = 0;
            for (int i = 0; i < 4; i++) {
                int digit = Character.digit(input.charAt(pos++), 16);
                if (digit < 0) {
                    throw error("Invalid hex digit in \\uXXXX escape sequence");
                }
                code = (code << 4) | digit;
            }
            return (char) code;
        }

        private Number parseNumber() {
            int start = pos;
            if (input.charAt(pos) == '-') {
                pos++;
                if (isAtEnd()) {
                    throw error("Invalid number");
                }
            }
            if (input.charAt(pos) == '0') {
                pos++;
                if (!isAtEnd() && isDigit(input.charAt(pos))) {
                    throw error("Leading zeros are not allowed in JSON numbers");
                }
            } else if (isDigit(input.charAt(pos))) {
                while (!isAtEnd() && isDigit(input.charAt(pos))) {
                    pos++;
                }
            } else {
                throw error("Invalid number");
            }

            boolean isFloat = false;
            if (!isAtEnd() && input.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                if (isAtEnd() || !isDigit(input.charAt(pos))) {
                    throw error("Expected digit after decimal point");
                }
                while (!isAtEnd() && isDigit(input.charAt(pos))) {
                    pos++;
                }
            }

            if (!isAtEnd() && (input.charAt(pos) == 'e' || input.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (!isAtEnd() && (input.charAt(pos) == '+' || input.charAt(pos) == '-')) {
                    pos++;
                }
                if (isAtEnd() || !isDigit(input.charAt(pos))) {
                    throw error("Expected digit in exponent");
                }
                while (!isAtEnd() && isDigit(input.charAt(pos))) {
                    pos++;
                }
            }

            String token = input.substring(start, pos);
            try {
                if (isFloat) {
                    double d = Double.parseDouble(token);
                    if (!Double.isFinite(d)) {
                        throw error("Number out of range: " + token);
                    }
                    return d;
                }
                return Long.parseLong(token);
            } catch (NumberFormatException e) {
                throw error("Invalid number literal: " + token);
            }
        }

        private void expectLiteral(String literal) {
            if (!input.startsWith(literal, pos)) {
                throw error("Expected '" + literal + "'");
            }
            pos += literal.length();
        }

        private boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }

        private IllegalArgumentException error(String message) {
            return new IllegalArgumentException(message + " at position " + pos);
        }
    }
}
