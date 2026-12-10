"""Passive phishing triage. Submitted content is never fetched or executed."""
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
import ipaddress
import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit

VERSION = "1.0"
MAX_TEXT = 120_000
MAX_EML = 700_000
URL = re.compile(r"(?i)(?:\bhttps?://|\bhxxps?://|\bwww\.)[^\s<>\"']{1,4096}")
URL_KEY = {"url", "u", "next", "redirect", "redirect_uri", "return", "returnurl", "continue", "dest", "destination", "target"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "ow.ly"}
ATTACHMENTS = {"exe", "scr", "js", "vbs", "hta", "lnk", "iso", "img", "msi", "ps1", "bat", "cmd", "com", "chm", "html", "htm", "docm", "xlsm", "pptm", "one"}
ARCHIVES = {"zip", "rar", "7z", "gz"}
CHANNELS = {"url", "email", "sms", "chat", "qr", "voice"}
LOOKALIKE = str.maketrans("аесорхуіјѕӏοαρ", "aecopxyijsl oap".replace(" ", ""))
SIGNALS = {
    "url-format": (0, "Some destinations could not be parsed or interpreted."),
    "link-label": (4, "Visible link text names a different host than the link destination."),
    "lookalike": (4, "A hostname resembles a supplied trusted hostname after character normalization."),
    "trusted-name": (2, "A supplied trusted name appears inside a different hostname."),
    "unicode": (1, "An internationalized domain needs visual comparison with the official hostname."),
    "userinfo": (4, "A URL contains user information before its actual hostname."),
    "redirect": (2, "A URL parameter embeds another destination on a different host."),
    "shortener": (2, "A shortened link conceals its final destination."),
    "ip": (2, "A link uses a raw IP address instead of a named host."),
    "http": (1, "A link uses unencrypted HTTP."),
    "reply-to": (2, "The Reply-To address differs from the sender and has a different hostname."),
    "sender": (3, "The From hostname differs from the supplied official domains."),
    "mail-auth": (2, "A supplied header reports an authentication problem. Confirm it in your mail gateway."),
    "credential": (3, "The text asks for credentials, a verification code, or account access."),
    "pressure": (1, "The text uses urgency or threatens an account or service interruption."),
    "payment": (3, "The text mentions a payment or bank detail change."),
    "mfa-push": (3, "The text asks the recipient to approve a sign-in prompt."),
    "callback": (2, "The text asks for a call to cancel or dispute a charge or renewal."),
    "remote": (3, "The text requests remote-access software or a screen-sharing session."),
    "consent": (3, "The input suggests an application is requesting account or mailbox permissions."),
    "recovery": (4, "The text mentions disclosure of a seed phrase, private key, or recovery phrase."),
    "attachment": (3, "An attachment filename indicates active content or an executable."),
    "archive": (1, "An archive attachment requires separate inspection."),
    "qr": (1, "The input asks the recipient to scan a QR code or contains a decoded QR payload."),
    "watchlist": (6, "A destination matches a hostname from the analyst-supplied watchlist."),
}


class MessageHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text = []
        self.links = []
        self.anchor = None
        self.skip = None

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip = tag
        if self.skip:
            return
        href = dict(attrs).get("href")
        if tag == "a" and href:
            self.anchor = (href, [])
        if tag == "br":
            self.text.append(" ")

    def handle_endtag(self, tag):
        if tag == self.skip:
            self.skip = None
            return
        if tag == "a":
            self.finish_link()
        if tag in ("div", "p", "td"):
            self.text.append(" ")

    def finish_link(self):
        if self.anchor:
            href, pieces = self.anchor
            self.links.append((href, "".join(pieces).strip()))
            self.anchor = None

    def handle_data(self, data):
        if not self.skip:
            self.text.append(data)
            if self.anchor:
                self.anchor[1].append(data)


def hostname(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    ascii_host = value.rstrip(".").encode("idna").decode("ascii").lower()
    if len(ascii_host) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
        for part in ascii_host.split(".")
    ):
        raise ValueError("Invalid hostname")
    return ascii_host


def domain_list(value):
    if not isinstance(value, str) or len(value) > 4000:
        raise ValueError("Enter at most 4,000 characters of hostnames.")
    try:
        result = {hostname(value) for value in re.split(r"[\s,;]+", value.strip()) if value}
    except (ValueError, UnicodeError):
        raise ValueError("Enter hostnames only, separated by spaces or commas.") from None
    if len(result) > 50 or any("." not in host and ":" not in host for host in result):
        raise ValueError("Enter up to 50 fully qualified hostnames.")
    return result


def matches(host, domains):
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def parsed_url(value):
    value = value.strip().rstrip(".,;!?)}")
    value = re.sub(r"(?i)^hxxp", "http", value)
    value = re.sub(r"(?i)\[\.\]|\(dot\)|\[dot\]", ".", value)
    if value.lower().startswith("www."):
        value = "https://" + value
    if value.startswith("//"):
        value = "https:" + value
    if len(value) > 4096 or "\\" in value or any(char.isspace() for char in value):
        raise ValueError("Invalid or ambiguous destination")
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Unsupported destination")
    _ = parts.port
    return parts, hostname(unquote(parts.hostname))


def skeleton(host):
    try:
        decoded = host.encode().decode("idna")
    except UnicodeError:
        decoded = host
    return unicodedata.normalize("NFKD", decoded).casefold().translate(LOOKALIKE)


def mail_domain(header):
    address = parseaddr(str(header))[1]
    if "@" not in address:
        return ""
    try:
        return hostname(address.rsplit("@", 1)[1])
    except (ValueError, UnicodeError):
        return ""


def extract_email(raw, trusted, add, gaps):
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
    except (RecursionError, ValueError):
        raise ValueError("The email structure could not be parsed within the supported limits.") from None
    fragments = [str(message.get("Subject", ""))]
    links = []
    sender, reply = (mail_domain(message.get(header, "")) for header in ("From", "Reply-To"))
    if len(message.get_all("From", [])) != 1 or not sender:
        gaps.add("A single From hostname could not be parsed.")
    elif trusted and not matches(sender, trusted):
        add("sender", sender)
    if sender and reply and reply != sender:
        add("reply-to", reply)
    headers = " ".join(str(value) for value in message.get_all("Authentication-Results", []))
    if re.search(r"(?i)\b(?:spf|dkim|dmarc)\s*=\s*(?:fail|softfail|permerror)\b", headers):
        add("mail-auth")
    gaps.add("Sender authentication was not independently verified.")
    parts = [message]
    for position, part in enumerate(parts):
        if position >= 100:
            gaps.add("Only the first 100 message parts were inspected.")
            break
        if part.defects:
            gaps.add("Some email structure could not be parsed reliably.")
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            suffix = str(filename or "").rstrip(". ").lower().rsplit(".", 1)[-1]
            if suffix in ATTACHMENTS:
                add("attachment", "." + suffix)
            if suffix in ARCHIVES:
                add("archive", "." + suffix)
            gaps.add("Attachments were checked by filename only.")
            continue
        if part.get_content_maintype() == "multipart" and part.is_multipart():
            parts.extend(part.iter_parts())
        elif part.get_content_type() in {"text/plain", "text/html"}:
            try:
                body = part.get_content(errors="replace")
            except (LookupError, ValueError):
                gaps.add("A message part used an unsupported encoding.")
                continue
            if len(body) > MAX_TEXT:
                gaps.add("A message part exceeded the inspection limit.")
            if part.get_content_type() == "text/html":
                parser = MessageHTML()
                try:
                    parser.feed(body[:MAX_TEXT])
                    parser.close()
                except (AssertionError, ValueError):
                    gaps.add("Some HTML markup could not be parsed reliably.")
                parser.finish_link()
                fragments.append("".join(parser.text))
                links.extend(parser.links)
            else:
                fragments.append(body[:MAX_TEXT])
        elif part.get_content_maintype() == "image":
            gaps.add("Inline images were not inspected. Submit QR images separately.")
        elif part.get_content_maintype() == "message":
            gaps.add("Nested email was not inspected. Submit it separately.")
        else:
            gaps.add("Some message content was outside the scope of text inspection.")
    return "\n".join(fragments), links


def classify(data, raw=None):
    channel = data.get("channel")
    if not isinstance(channel, str) or channel not in CHANNELS:
        raise ValueError("Choose a phishing assessment input type.")
    text = data.get("text", "")
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        raise ValueError("Paste at most 120,000 characters.")
    if not text.strip() and raw is None:
        raise ValueError("Paste content or select an email file.")
    trusted = domain_list(data.get("trusted", ""))
    watch = domain_list(data.get("watch", ""))
    signals, gaps, hosts = {}, set(), set()

    def add(code, host=None):
        entries = signals.setdefault(code, set())
        if host:
            entries.add(host)

    if channel == "qr":
        add("qr")
    links = []
    if raw is not None or channel == "email":
        source = raw if raw is not None else text.encode()
        if not source.strip() or len(source) > MAX_EML:
            raise ValueError("Select a nonempty email under 700 KB.")
        text, links = extract_email(source, trusted, add, gaps)
    if len(text) > MAX_TEXT:
        gaps.add("The combined message text exceeded the inspection limit.")
        text = text[:MAX_TEXT]
    links.extend((value, "") for value in URL.findall(text))
    if channel in {"url", "qr"} and not links:
        links.append((text, ""))
    unique = list(dict.fromkeys(links))
    if len(unique) > 80:
        gaps.add("Only the first 80 distinct links were inspected.")
    for value, label in unique[:80]:
        try:
            parts, host = parsed_url(value)
        except (ValueError, UnicodeError):
            add("url-format")
            gaps.add("Some destinations were unverified.")
            continue
        hosts.add(host)
        if label and URL.match(label):
            try:
                _, visible = parsed_url(label)
                if visible != host:
                    add("link-label", host)
            except (ValueError, UnicodeError):
                pass
        if matches(host, watch):
            add("watchlist", host)
        if not matches(host, trusted):
            if any(skeleton(host) == skeleton(domain) or skeleton(host).endswith("." + skeleton(domain)) for domain in trusted):
                add("lookalike", host)
            elif any(domain in host for domain in trusted):
                add("trusted-name", host)
        if "xn--" in host:
            add("unicode", host)
        if parts.username is not None:
            add("userinfo", host)
        if matches(host, SHORTENERS):
            add("shortener", host)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            add("ip", host)
        if parts.scheme == "http":
            add("http", host)
        parameters = parse_qsl(parts.query[:4096], keep_blank_values=True)[:80]
        for key, nested in parameters:
            if key.lower() not in URL_KEY:
                continue
            try:
                _, redirect = parsed_url(unquote(nested))
            except (ValueError, UnicodeError):
                continue
            if redirect != host:
                hosts.add(redirect)
                add("redirect", redirect)
                if matches(redirect, watch):
                    add("watchlist", redirect)
        if "/authorize" in parts.path.lower() and any(key.lower() in {"scope", "client_id"} for key, _ in parameters):
            add("consent", host)

    patterns = {
        "credential": r"(?:verify|confirm|share|send|enter|provide|reset|update|re.authenticat\w*)\s+(?:\w+\s+){0,4}(?:password|otp\b|credentials?|verification code|security code|account|mfa code|sign.in)",
        "pressure": r"\b(?:urgent|immediately|final warning|act now|within \d+ (?:minutes?|hours?)|account (?:is |will be )?(?:suspended|disabled|locked))\b",
        "payment": r"\b(?:wire transfer|new bank details|changed bank|direct deposit change|gift cards?|pay (?:a |the )?(?:small |redelivery )?fee|payment instructions|send (?:money|payment) (?:via|to|by) (?:momo|mobile money))\b",
        "mfa-push": r"\b(?:accept|approve|tap)\s+(?:\w+\s+){0,4}(?:mfa prompt|push notification|sign.in prompt|login request|authentication request)\b",
        "callback": r"\b(?:call|phone|ring)\b[^.!?\n]{0,80}\b(?:cancel|dispute|reverse|refund)\b[^.!?\n]{0,45}\b(?:charge|renewal|subscription|payment|transaction)\b",
        "remote": r"\b(?:anydesk|teamviewer|quick assist|remote access|screen.sharing)\b",
        "consent": r"(?:grant|approve|allow)\s+(?:\w+\s+){0,4}(?:permissions|access to (?:your )?(?:mailbox|email|files))",
        "recovery": r"(?:share|send|enter|verify|provide)\s+(?:\w+\s+){0,4}(?:seed phrase|private key|recovery phrase)",
        "qr": r"\bscan\s+(?:\w+\s+){0,3}qr code\b",
    }
    normalized = unicodedata.normalize("NFKC", text)
    for rule, pattern in patterns.items():
        if re.search(pattern, normalized, re.IGNORECASE):
            add(rule)

    total = sum(SIGNALS[code][0] for code in signals)
    if total >= 6:
        verdict = "High suspicion"
        action = "Pause and report through your incident channel. If someone acted on the request, tell the security team what was shared or approved."
    elif total >= 2:
        verdict = "Needs review"
        action = "Verify the request through a known phone number, official app, or bookmarked site before acting."
    elif (channel in {"qr", "url"} and not hosts) or "url-format" in signals:
        verdict = "Insufficient evidence"
        action = "Submit more context or a complete destination for review. Verify the request independently."
    else:
        verdict = "Few observed indicators"
        action = "For unexpected requests, confirm through a known channel before opening, signing in, or making a payment."
    gaps.add("Live destinations, redirect behavior, reputation, and account ownership were not verified.")
    if channel == "voice":
        gaps.add("Voice triage uses the supplied transcript. Audio and speaker identity were not analyzed.")
    return {
        "engineVersion": VERSION, "channel": channel, "verdict": verdict, "action": action,
        "hosts": sorted(hosts), "coverageGaps": sorted(gaps),
        "indicators": [{"id": code, "explanation": SIGNALS[code][1], "hosts": sorted(signals[code])[:20]}
                       for code in sorted(signals, key=lambda code: (-SIGNALS[code][0], code))],
    }
