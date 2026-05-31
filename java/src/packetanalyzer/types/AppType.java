package packetanalyzer.types;

public enum AppType {
    UNKNOWN("Unknown"),
    HTTP("HTTP"),
    HTTPS("HTTPS"),
    DNS("DNS"),
    TLS("TLS"),
    QUIC("QUIC"),
    GOOGLE("Google"),
    FACEBOOK("Facebook"),
    YOUTUBE("YouTube"),
    TWITTER("Twitter/X"),
    INSTAGRAM("Instagram"),
    NETFLIX("Netflix"),
    AMAZON("Amazon"),
    MICROSOFT("Microsoft"),
    APPLE("Apple"),
    WHATSAPP("WhatsApp"),
    TELEGRAM("Telegram"),
    TIKTOK("TikTok"),
    SPOTIFY("Spotify"),
    ZOOM("Zoom"),
    DISCORD("Discord"),
    GITHUB("GitHub"),
    CLOUDFLARE("Cloudflare");

    private final String name;

    AppType(String name) {
        this.name = name;
    }

    @Override
    public String toString() {
        return name;
    }

    public static AppType fromString(String name) {
        for (AppType type : AppType.values()) {
            if (type.name.equalsIgnoreCase(name) || type.name().equalsIgnoreCase(name)) {
                return type;
            }
        }
        return UNKNOWN;
    }

    public static AppType sniToAppType(String sni) {
        if (sni == null || sni.isEmpty()) return UNKNOWN;

        String lowerSni = sni.toLowerCase();

        if (lowerSni.contains("youtube") ||
            lowerSni.contains("ytimg") ||
            lowerSni.contains("youtu.be") ||
            lowerSni.contains("yt3.ggpht")) {
            return YOUTUBE;
        }

        if (lowerSni.contains("google") ||
            lowerSni.contains("gstatic") ||
            lowerSni.contains("googleapis") ||
            lowerSni.contains("ggpht") ||
            lowerSni.contains("gvt1")) {
            return GOOGLE;
        }

        if (lowerSni.contains("facebook") ||
            lowerSni.contains("fbcdn") ||
            lowerSni.contains("fb.com") ||
            lowerSni.contains("meta.com")) {
            return FACEBOOK;
        }

        if (lowerSni.contains("instagram") ||
            lowerSni.contains("cdninstagram")) {
            return INSTAGRAM;
        }

        if (lowerSni.contains("whatsapp") ||
            lowerSni.contains("wa.me")) {
            return WHATSAPP;
        }

        if (lowerSni.contains("twitter") ||
            lowerSni.contains("twimg") ||
            lowerSni.contains("x.com") ||
            lowerSni.contains("t.co")) {
            return TWITTER;
        }

        if (lowerSni.contains("netflix") ||
            lowerSni.contains("nflxvideo") ||
            lowerSni.contains("nflximg")) {
            return NETFLIX;
        }

        if (lowerSni.contains("amazon") ||
            lowerSni.contains("amazonaws") ||
            lowerSni.contains("cloudfront") ||
            lowerSni.contains("aws")) {
            return AMAZON;
        }

        if (lowerSni.contains("microsoft") ||
            lowerSni.contains("msn.com") ||
            lowerSni.contains("office") ||
            lowerSni.contains("azure") ||
            lowerSni.contains("live.com") ||
            lowerSni.contains("outlook") ||
            lowerSni.contains("bing")) {
            return MICROSOFT;
        }

        if (lowerSni.contains("apple") ||
            lowerSni.contains("icloud") ||
            lowerSni.contains("mzstatic") ||
            lowerSni.contains("itunes")) {
            return APPLE;
        }

        if (lowerSni.contains("telegram") ||
            lowerSni.contains("t.me")) {
            return TELEGRAM;
        }

        if (lowerSni.contains("tiktok") ||
            lowerSni.contains("tiktokcdn") ||
            lowerSni.contains("musical.ly") ||
            lowerSni.contains("bytedance")) {
            return TIKTOK;
        }

        if (lowerSni.contains("spotify") ||
            lowerSni.contains("scdn.co")) {
            return SPOTIFY;
        }

        if (lowerSni.contains("zoom")) {
            return ZOOM;
        }

        if (lowerSni.contains("discord") ||
            lowerSni.contains("discordapp")) {
            return DISCORD;
        }

        if (lowerSni.contains("github") ||
            lowerSni.contains("githubusercontent")) {
            return GITHUB;
        }

        if (lowerSni.contains("cloudflare") ||
            lowerSni.contains("cf-")) {
            return CLOUDFLARE;
        }

        return HTTPS;
    }
}
