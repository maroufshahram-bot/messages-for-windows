package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

type SMS struct {
	ID      string
	Peer    string
	Body    string
	At      time.Time
	Out     bool
	Read    bool
	Star    bool
	Deleted time.Time
	Class   string
	Reason  string
}

type Thread struct {
	Number   string
	Name     string
	Category string
	Draft    string
	Pinned   bool
	Archived bool
	Muted    bool
	Locked   bool
	Trust    string
}
type Settings struct {
	ResumeListener bool
	Theme          string
	Font           string
	PersianFont    string
	EnglishFont    string
	Language       string
	Accent         string
	ChatBackground string
	Incoming       string
	Outgoing       string
	Spam           string
	Phrases        []string
	Sound          bool
	BackupDays     int
}
type Database struct {
	Messages []SMS
	Threads  map[string]Thread
	Settings Settings
	Learned  map[string]bool
	PIN      string
}

func defaults() Database {
	return Database{Threads: map[string]Thread{}, Learned: map[string]bool{}, Settings: Settings{Theme: "midnight", Font: "medium", Language: "fa", Spam: "standard", Sound: true}}
}
func normalize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r == 'ي' || r == 'ى':
			b.WriteRune('ی')
		case r == 'ك':
			b.WriteRune('ک')
		case r == 'ة':
			b.WriteRune('ه')
		case r == 'أ' || r == 'إ':
			b.WriteRune('ا')
		case r == 'ـ' || r == '\u200c' || r == '\u200d':
			b.WriteRune(' ')
		case unicode.Is(unicode.M, r) || unicode.Is(unicode.Cf, r):
		case r >= '۰' && r <= '۹':
			b.WriteRune('0' + r - '۰')
		case r >= '٠' && r <= '٩':
			b.WriteRune('0' + r - '٠')
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

var digits = regexp.MustCompile(`[0-9]+`)
var numberRx = regexp.MustCompile(`^\+?[0-9]{3,20}$`)
var iranMobile = regexp.MustCompile(`^(?:\+98|0098|98)9[0-9]{9}$`)

func peerKey(s string) string {
	plain := normalize(s)
	stripped := strings.NewReplacer(" ", "", "-", "", ")", "", "(", "", ".", "").Replace(plain)
	if iranMobile.MatchString(stripped) {
		return "0" + stripped[len(stripped)-10:]
	}
	if numberRx.MatchString(stripped) {
		return stripped
	}
	return plain
}
func digest(body string) string {
	normalized := digits.ReplaceAllString(normalize(body), "#")
	if len([]rune(normalized)) < 12 {
		return ""
	}
	d := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(d[:])
}

var linksRx = regexp.MustCompile(`(?i)(?:https?://|www\.)[^\s<>]+|(?:[a-z0-9-]+\.)+(?:ir|com|net|org|io|app|shop|top|xyz|link)(?:[/][^\s<>]*)?`)

func containsTerm(s, terms string) bool {
	for _, term := range strings.Split(terms, "|") {
		if term != "" && strings.Contains(s, term) {
			return true
		}
	}
	return false
}
func classify(db Database, peer, body string) (string, string) {
	thread := db.Threads[peer]
	if thread.Trust == "blocked" {
		return "spam", "blocked"
	}
	text := normalize(body)
	threat := containsTerm(text, "ابلاغیه|ثنا|مسدود|قطع یارانه|جریمه|عودت مرسوله|پرداخت هزینه|account suspended|delivery fee|unpaid toll")
	credential := containsTerm(text, "اطلاعات بانکی|شماره کارت|رمز کارت|cvv2|card details|verify your account")
	prize := containsTerm(text, "برنده شده|جایزه نقدی|وام بدون ضامن|claim your prize|you have won")
	action := containsTerm(text, "کلیک|لینک زیر|پرداخت کنید|وارد کن|تایید کنید|نصب کنید|click|tap here|confirm|pay now")
	ads := containsTerm(text, "تخفیف|حراج|پیشنهاد ویژه|فروش اقساطی|مشاوره رایگان|discount|flash sale|special offer")
	bank := containsTerm(text, "مانده حساب|موجودی حساب|برداشت از حساب|واریز به حساب|مبلغ برداشت|available balance|debited|credited") || (containsTerm(text, "بانک|بلوبانک") && containsTerm(text, "برداشت|واریز|موجودی|مانده|تراکنش"))
	otp := containsTerm(text, "رمز پویا|رمز یکبار مصرف|رمز یک بار مصرف|کد تایید|کد ورود|verification code|one-time password|security code|your otp") && digits.MatchString(text)
	risky, deceptive, shortened, hasLink := false, false, false, false
	for _, link := range linksRx.FindAllString(text, -1) {
		hasLink = true
		if !strings.HasPrefix(link, "http") {
			link = "https://" + link
		}
		u, err := url.Parse(link)
		if err != nil {
			risky = true
			continue
		}
		host := u.Hostname()
		safe := false
		for _, domain := range []string{"adliran.ir", "post.ir", "gov.ir", "shaparak.ir"} {
			safe = safe || host == domain || strings.HasSuffix(host, "."+domain)
			deceptive = deceptive || strings.Contains(host, domain+".")
		}
		deceptive = deceptive || u.User != nil || net.ParseIP(host) != nil
		risky = risky || !safe || u.Scheme == "http"
		shortened = shortened || containsTerm(host, "bit.ly|tinyurl.com|t.co|is.gd|cutt.ly")
	}
	if db.Settings.Spam != "off" && thread.Trust != "trusted" && (deceptive || (risky && (threat || credential || prize) && action)) {
		if thread.Name != "" {
			return "review", "suspicious-link"
		}
		for _, m := range db.Messages {
			if m.Peer == peer && m.Out && m.Deleted.IsZero() {
				return "review", "suspicious-link"
			}
		}
		return "spam", "suspicious-link"
	}
	if bank && !hasLink {
		return "bank", "transaction"
	}
	if otp && !hasLink {
		return "service", "verification"
	}
	if thread.Trust == "trusted" || db.Settings.Spam == "off" {
		return "inbox", ""
	}
	for _, m := range db.Messages {
		if m.Peer == peer && m.Out && m.Deleted.IsZero() {
			return "inbox", ""
		}
	}
	if db.Learned[digest(body)] {
		return "spam", "learned"
	}
	for _, phrase := range db.Settings.Phrases {
		if p := normalize(phrase); p != "" && strings.Contains(text, p) {
			return "review", "custom-phrase"
		}
	}
	if prize && action {
		if db.Settings.Spam == "strict" {
			return "spam", "suspicious-claim"
		}
		return "review", "suspicious-claim"
	}
	if ads && (hasLink || !numberRx.MatchString(peer) || db.Settings.Spam == "strict" || containsTerm(text, "همین حالا|فرصت محدود|خرید کنید|لغو|shop now")) {
		return "promo", "promotion"
	}
	if containsTerm(text, "کد رهگیری|شماره پیگیری|تحویل مرسوله|نوبت شما|صورتحساب|invoice|appointment reminder|order confirmation") {
		return "service", "service"
	}
	if shortened {
		return "review", "short-link"
	}
	return "inbox", ""
}
