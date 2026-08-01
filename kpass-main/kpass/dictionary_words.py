"""A sample list of everyday English dictionary words used to flag
passwords built from a single plain word plus a few digits/symbols
(e.g. 'Summer2024!', 'Cricket99') - a very common and weak pattern
that pure character-class/length rules miss."""

DICTIONARY_WORDS = {
    "summer", "winter", "spring", "autumn", "monday", "tuesday",
    "wednesday", "thursday", "friday", "saturday", "sunday", "january",
    "february", "march", "april", "june", "july", "august", "september",
    "october", "november", "december", "love", "hate", "happy", "sad",
    "angry", "cool", "hot", "cold", "warm", "sunny", "rainy", "cloudy",
    "cricket", "football", "hockey", "tennis", "swim", "swimming",
    "college", "school", "university", "student", "teacher", "doctor",
    "engineer", "manager", "office", "computer", "mobile", "internet",
    "wifi", "network", "server", "cloud", "data", "system", "secure",
    "security", "password", "login", "welcome", "hello", "world",
    "friend", "family", "mother", "father", "brother", "sister", "baby",
    "child", "children", "wife", "husband", "boyfriend", "girlfriend",
    "dog", "cat", "bird", "fish", "lion", "tiger", "elephant", "horse",
    "money", "dollar", "rupee", "bank", "credit", "debit", "account",
    "india", "delhi", "mumbai", "punjab", "chandigarh", "america",
    "london", "canada", "australia", "japan", "china", "germany",
    "france", "italy", "spain", "russia", "brazil", "mexico",
    "cricket11", "player", "captain", "champion", "winner", "trophy",
    "college123", "exam", "study", "homework", "project", "assignment",
    "birthday", "anniversary", "wedding", "party", "festival", "diwali",
    "christmas", "newyear", "holiday", "vacation", "travel", "journey",
    "flower", "garden", "tree", "forest", "mountain", "river", "ocean",
    "beach", "island", "desert", "valley", "village", "city", "town",
}
