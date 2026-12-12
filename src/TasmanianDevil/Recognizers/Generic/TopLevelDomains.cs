namespace TasmanianDevil.Recognizers.Generic;

/// <summary>
/// Top-level domains accepted when a host name appears without a scheme (<c>example.org/page</c>).
/// A URL with a scheme (<c>https://...</c>) is recognized whatever its host, so this list only decides
/// which bare words-with-a-dot count as domains.
/// </summary>
internal static class TopLevelDomains
{
    private static readonly HashSet<string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        "ac", "academy", "accountant", "accountants", "actor", "ad", "adult", "ae", "aero", "af", "africa",
        "ag", "agency", "ai", "airforce", "al", "am", "an", "ao", "apartments", "app", "aq", "ar", "archi",
        "army", "art", "as", "asia", "associates", "at", "attorney", "au", "auction", "audio", "auto",
        "autos", "aw", "ax", "az", "ba", "baby", "band", "bank", "bar", "bargains", "bb", "bd", "be",
        "beer", "berlin", "best", "bet", "bf", "bg", "bh", "bi", "bid", "bike", "bio", "biz", "bj",
        "black", "blackfriday", "blog", "blue", "bm", "bn", "bo", "boats", "bond", "boo", "boston", "bot",
        "boutique", "br", "bs", "bt", "build", "builders", "business", "buzz", "bv", "bw", "by", "bz",
        "ca", "cab", "cafe", "cam", "camera", "camp", "capital", "car", "cards", "care", "careers", "cars",
        "casa", "cash", "casino", "cat", "catering", "cc", "cd", "center", "ceo", "cf", "cfd", "cg", "ch",
        "charity", "chat", "cheap", "christmas", "church", "ci", "city", "ck", "cl", "claims", "cleaning",
        "click", "clinic", "clothing", "cloud", "club", "cm", "cn", "co", "codes", "coffee", "college",
        "com", "community", "company", "computer", "condos", "construction", "consulting", "contact",
        "contractors", "cooking", "cool", "coop", "coupons", "courses", "cr", "credit", "creditcard",
        "cricket", "cruises", "cu", "cv", "cw", "cx", "cy", "cyou", "cz", "dad", "dance", "date", "dating",
        "day", "de", "degree", "delivery", "democrat", "dental", "dentist", "desi", "design", "dev",
        "diamonds", "diet", "digital", "direct", "directory", "discount", "dj", "dk", "dm", "do", "doctor",
        "dog", "domains", "download", "dz", "earth", "ec", "eco", "edu", "education", "ee", "eg", "email",
        "energy", "engineer", "engineering", "enterprises", "equipment", "er", "es", "esq", "estate", "et",
        "eu", "events", "exchange", "expert", "exposed", "express", "fail", "faith", "family", "fans",
        "farm", "fashion", "feedback", "fi", "film", "finance", "financial", "fish", "fishing", "fit",
        "fitness", "fj", "fk", "flights", "florist", "flowers", "fm", "fo", "football", "forsale",
        "foundation", "fr", "fun", "fund", "furniture", "futbol", "fyi", "ga", "gallery", "game", "games",
        "garden", "gay", "gb", "gd", "gdn", "ge", "gf", "gg", "gh", "gi", "gifts", "gives", "giving", "gl",
        "glass", "global", "gm", "gmbh", "gn", "gold", "golf", "gov", "gp", "gq", "gr", "graphics",
        "gratis", "green", "gripe", "group", "gs", "gt", "gu", "guide", "guitars", "guru", "gw", "gy",
        "hair", "hamburg", "haus", "health", "healthcare", "help", "hiphop", "hk", "hm", "hn", "hockey",
        "holdings", "holiday", "homes", "horse", "hospital", "host", "hosting", "hotel", "house", "how",
        "hr", "ht", "hu", "icu", "id", "ie", "il", "im", "in", "info", "ink", "institute", "insurance",
        "insure", "int", "international", "investments", "io", "iq", "ir", "irish", "is", "it", "je",
        "jetzt", "jewelry", "jm", "jo", "jobs", "jp", "juegos", "kaufen", "ke", "kg", "kh", "ki", "kids",
        "kitchen", "kiwi", "km", "kn", "kp", "kr", "krd", "kw", "ky", "kyoto", "kz", "la", "land", "lat",
        "law", "lawyer", "lb", "lc", "lease", "legal", "lgbt", "li", "life", "lighting", "limited", "limo",
        "link", "live", "lk", "loan", "loans", "lol", "london", "love", "lr", "ls", "lt", "ltd", "ltda",
        "lu", "luxury", "lv", "ly", "ma", "maison", "management", "market", "marketing", "markets", "mba",
        "mc", "md", "me", "media", "melbourne", "meme", "memorial", "men", "mg", "mh", "miami", "mil",
        "mk", "ml", "mm", "mn", "mo", "mobi", "moda", "moe", "mom", "money", "monster", "mortgage",
        "motorcycles", "mov", "movie", "mp", "mq", "mr", "ms", "mt", "mu", "museum", "mv", "mw", "mx",
        "my", "mz", "na", "nagoya", "name", "navy", "nc", "ne", "net", "network", "new", "news", "nf",
        "ng", "ngo", "ni", "ninja", "nl", "no", "now", "np", "nr", "nu", "nyc", "nz", "observer",
        "okinawa", "om", "one", "ong", "onl", "online", "org", "organic", "osaka", "pa", "page", "paris",
        "partners", "parts", "party", "pe", "pet", "pf", "pg", "ph", "phd", "photo", "photography",
        "photos", "pics", "pictures", "pink", "pizza", "pk", "pl", "place", "plumbing", "plus", "pm", "pn",
        "poker", "porn", "post", "pr", "press", "pro", "productions", "prof", "promo", "properties",
        "property", "protection", "ps", "pt", "pub", "pw", "py", "qa", "quest", "racing", "re", "recipes",
        "red", "rehab", "reise", "reisen", "rent", "rentals", "repair", "report", "republican", "rest",
        "restaurant", "review", "reviews", "rip", "ro", "rocks", "rodeo", "rs", "rsvp", "ru", "run", "rw",
        "sa", "saarland", "sale", "salon", "sarl", "sb", "sbs", "sc", "school", "schule", "science", "sd",
        "se", "services", "sex", "sexy", "sg", "sh", "shoes", "shop", "shopping", "show", "si", "singles",
        "site", "sj", "sk", "skin", "sl", "sm", "sn", "so", "soccer", "social", "software", "solar",
        "solutions", "soy", "space", "spiegel", "sr", "st", "store", "studio", "study", "style", "su",
        "sucks", "supply", "support", "surf", "surgery", "sv", "sx", "sy", "systems", "sz", "tax", "taxi",
        "tc", "td", "team", "tech", "technology", "tel", "tf", "tg", "th", "theater", "tips", "tires",
        "tj", "tk", "tl", "tm", "tn", "to", "today", "tools", "top", "tours", "town", "toys", "tp", "tr",
        "trade", "training", "travel", "tt", "tube", "tv", "tw", "tz", "ua", "ug", "uk", "university",
        "uno", "us", "uy", "uz", "va", "vacations", "vc", "ve", "ventures", "vet", "vg", "vi", "video",
        "villas", "vin", "vip", "vision", "vlaanderen", "vn", "vodka", "vote", "voting", "voyage", "vu",
        "wales", "wang", "watch", "webcam", "website", "wedding", "wf", "wiki", "wine", "work", "works",
        "world", "ws", "wtf", "xxx", "xyz", "ye", "yoga", "yokohama", "you", "yt", "za", "zm", "zone",
        "zw",
    };

    // Top-level domains that are, far more often, something else when they follow a dot in running
    // text: a file extension ("README.md", "main.py", "libssl.so") or a member name in source code
    // ("user.id", "self.name", "rect.top"). A bare host ending in one of these needs more than its
    // shape to count as a URL - see UrlRecognizer. Curated by hand; when in doubt a domain stays out,
    // because an entry here costs recall for every site under it.
    private static readonly HashSet<string> Ambiguous = new(StringComparer.OrdinalIgnoreCase)
    {
        "app", "audio", "bar", "best", "black", "blue", "build", "cab", "car", "cards", "cash", "cat",
        "cc", "center", "chat", "city", "click", "codes", "company", "contact", "credit", "date", "day",
        "dog", "download", "email", "events", "family", "fit", "fun", "game", "games", "gd", "global",
        "gold", "green", "group", "help", "host", "id", "info", "int", "life", "link", "live", "md",
        "media", "ml", "mm", "mov", "name", "network", "new", "now", "one", "page", "parts", "photo",
        "photos", "pink", "place", "plus", "pm", "post", "pro", "properties", "property", "ps", "pub",
        "py", "red", "report", "rest", "review", "reviews", "rs", "run", "sh", "show", "so", "space",
        "style", "support", "tax", "team", "tf", "today", "tools", "top", "video", "watch", "work",
        "works", "world", "zone",
    };

    // second-level labels registries sell names under ("example.co.id", "example.com.py")
    private static readonly HashSet<string> RegistrySecondLevel = new(StringComparer.OrdinalIgnoreCase)
    {
        "ac", "co", "com", "edu", "go", "gov", "mil", "ne", "net", "or", "org",
    };

    /// <summary>Returns <c>true</c> when <paramref name="label"/> is a known top-level domain (case-insensitive).</summary>
    public static bool Contains(ReadOnlySpan<char> label) =>
        Known.GetAlternateLookup<ReadOnlySpan<char>>().Contains(label);

    /// <summary>
    /// Returns <c>true</c> when <paramref name="label"/> is a top-level domain that is more often a
    /// file extension or a member name than a domain (case-insensitive).
    /// </summary>
    public static bool IsAmbiguous(ReadOnlySpan<char> label) =>
        Ambiguous.GetAlternateLookup<ReadOnlySpan<char>>().Contains(label);

    /// <summary>
    /// Returns <c>true</c> when <paramref name="label"/> is a second-level label that a registry sells
    /// names under, such as the <c>co</c> of <c>example.co.id</c> (case-insensitive).
    /// </summary>
    public static bool IsRegistrySecondLevel(ReadOnlySpan<char> label) =>
        RegistrySecondLevel.GetAlternateLookup<ReadOnlySpan<char>>().Contains(label);

    /// <summary>The ambiguous top-level domains, for tests.</summary>
    internal static IReadOnlyCollection<string> AmbiguousDomains => Ambiguous;
}
