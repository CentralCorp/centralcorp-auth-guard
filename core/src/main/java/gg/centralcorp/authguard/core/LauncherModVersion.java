package gg.centralcorp.authguard.core;

import java.util.Arrays;

/**
 * Semantic version parser and comparator supporting pre-release tags such as
 * {@code 5.0.0-preview.21} vs {@code 5.0.0-preview.20} vs {@code 5.0.0}.
 */
public final class LauncherModVersion implements Comparable<LauncherModVersion> {

    private final int major;
    private final int minor;
    private final int patch;
    private final String[] preRelease;
    private final String raw;

    private LauncherModVersion(int major, int minor, int patch, String[] preRelease, String raw) {
        this.major = major;
        this.minor = minor;
        this.patch = patch;
        this.preRelease = preRelease;
        this.raw = raw;
    }

    public static LauncherModVersion parse(String version) {
        if (version == null) {
            throw new IllegalArgumentException("Version must not be null");
        }
        String trimmed = version.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Version must not be empty");
        }
        String normalized = trimmed;
        if (normalized.charAt(0) == 'v' || normalized.charAt(0) == 'V') {
            normalized = normalized.substring(1);
        }

        // Strip build metadata (+...)
        int plusIdx = normalized.indexOf('+');
        if (plusIdx >= 0) {
            normalized = normalized.substring(0, plusIdx);
        }

        String corePart;
        String[] preParts;
        int dashIdx = normalized.indexOf('-');
        if (dashIdx >= 0) {
            corePart = normalized.substring(0, dashIdx);
            String preRaw = normalized.substring(dashIdx + 1);
            if (preRaw.isEmpty()) {
                throw new IllegalArgumentException("Empty pre-release segment in version: " + version);
            }
            preParts = preRaw.split("\\.", -1);
            for (String p : preParts) {
                if (p.isEmpty()) {
                    throw new IllegalArgumentException("Empty pre-release identifier in version: " + version);
                }
            }
        } else {
            corePart = normalized;
            preParts = new String[0];
        }

        String[] nums = corePart.split("\\.", -1);
        if (nums.length < 1 || nums.length > 3) {
            throw new IllegalArgumentException("Invalid semver core in version: " + version);
        }

        int maj = parseNonNegInt(nums[0], version);
        int min = nums.length >= 2 ? parseNonNegInt(nums[1], version) : 0;
        int pat = nums.length >= 3 ? parseNonNegInt(nums[2], version) : 0;

        return new LauncherModVersion(maj, min, pat, preParts, trimmed);
    }

    /**
     * Compares two semver strings; returns {@code -1}, {@code 0}, or {@code 1}.
     */
    public static int compareVersions(String a, String b) {
        return parse(a).compareTo(parse(b));
    }

    /**
     * Returns {@code true} if {@code actual} is greater than or equal to {@code minimum}.
     * Returns {@code false} if {@code actual} is blank or invalid when {@code minimum} is set.
     */
    public static boolean meetsMinimum(String actual, String minimum) {
        if (minimum == null || minimum.trim().isEmpty()) {
            return true;
        }
        if (actual == null || actual.trim().isEmpty()) {
            return false;
        }
        try {
            return parse(actual).compareTo(parse(minimum)) >= 0;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    @Override
    public int compareTo(LauncherModVersion other) {
        int c = Integer.compare(this.major, other.major);
        if (c != 0) {
            return c;
        }
        c = Integer.compare(this.minor, other.minor);
        if (c != 0) {
            return c;
        }
        c = Integer.compare(this.patch, other.patch);
        if (c != 0) {
            return c;
        }

        boolean thisPre = this.preRelease.length > 0;
        boolean otherPre = other.preRelease.length > 0;
        if (!thisPre && !otherPre) {
            return 0;
        }
        if (!thisPre) {
            return 1; // release > pre-release
        }
        if (!otherPre) {
            return -1; // pre-release < release
        }

        int len = Math.min(this.preRelease.length, other.preRelease.length);
        for (int i = 0; i < len; i++) {
            String a = this.preRelease[i];
            String b = other.preRelease[i];
            if (a.equals(b)) {
                continue;
            }
            boolean aNum = isAllDigits(a);
            boolean bNum = isAllDigits(b);
            if (aNum && bNum) {
                return Long.compare(Long.parseLong(a), Long.parseLong(b));
            }
            if (aNum) {
                return -1; // numeric < non-numeric per SemVer 2.0.0
            }
            if (bNum) {
                return 1;
            }
            return a.compareTo(b);
        }
        return Integer.compare(this.preRelease.length, other.preRelease.length);
    }

    public int getMajor() {
        return major;
    }

    public int getMinor() {
        return minor;
    }

    public int getPatch() {
        return patch;
    }

    public String[] getPreRelease() {
        return Arrays.copyOf(preRelease, preRelease.length);
    }

    public String getRaw() {
        return raw;
    }

    @Override
    public String toString() {
        return raw;
    }

    private static int parseNonNegInt(String s, String full) {
        if (!isAllDigits(s)) {
            throw new IllegalArgumentException("Non-numeric version component '" + s + "' in: " + full);
        }
        return Integer.parseInt(s);
    }

    private static boolean isAllDigits(String s) {
        if (s == null || s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
