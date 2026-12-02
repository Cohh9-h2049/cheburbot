// Telegram-бот: определяет внешний IPv4 сервера и проверяет его через API cheburcheck.ru.
// Только стандартная библиотека, зависимостей нет.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const apiBase = "https://cheburcheck.ru/api/v1"

var (
	botToken   string
	probeToken string // необязательный, нужен только для /probe
	allowed    = map[int64]bool{} // ID чатов (групп), из которых бот принимает команды

	ipServices = []string{
		"https://api.ipify.org",
		"https://ipv4.icanhazip.com",
		"https://ifconfig.me/ip",
	}

	httpc = &http.Client{Timeout: 20 * time.Second}
	pollc = &http.Client{Timeout: 70 * time.Second} // long polling Telegram = 50с
)

// ---------- утилиты ----------

func esc(s string) string { return html.EscapeString(s) }

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// Токен бота попадает в URL, а net/http кладёт URL в текст ошибок — вычищаем перед логированием.
func scrub(err error) string {
	s := err.Error()
	if botToken != "" {
		s = strings.ReplaceAll(s, botToken, "***")
	}
	return s
}

func present(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	}
	return true
}

func joinAny(list []any) string {
	parts := make([]string, 0, len(list))
	for _, v := range list {
		parts = append(parts, fmt.Sprint(v))
	}
	return strings.Join(parts, ", ")
}

func getJSON(ctx context.Context, c *http.Client, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	return json.Unmarshal(body, out)
}

// ---------- Telegram ----------

type tgUser struct {
	ID int64 `json:"id"`
}
type tgChat struct {
	ID int64 `json:"id"`
}
type tgMessage struct {
	Text string  `json:"text"`
	From *tgUser `json:"from"`
	Chat tgChat  `json:"chat"`
}
type tgUpdate struct {
	UpdateID int        `json:"update_id"`
	Message  *tgMessage `json:"message"`
}
type tgResponse struct {
	OK          bool       `json:"ok"`
	Result      []tgUpdate `json:"result"`
	Description string     `json:"description"`
}

func getUpdates(ctx context.Context, offset int) ([]tgUpdate, error) {
	u := fmt.Sprintf(
		"https://api.telegram.org/bot%s/getUpdates?timeout=50&offset=%d&allowed_updates=%s",
		botToken, offset, url.QueryEscape(`["message"]`),
	)
	var r tgResponse
	if err := getJSON(ctx, pollc, u, &r); err != nil {
		return nil, err
	}
	if !r.OK {
		return nil, errors.New(r.Description)
	}
	return r.Result, nil
}

func send(ctx context.Context, chatID int64, text string) {
	form := url.Values{
		"chat_id":                  {strconv.FormatInt(chatID, 10)},
		"text":                     {truncate(text, 4000)},
		"parse_mode":               {"HTML"},
		"disable_web_page_preview": {"true"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://api.telegram.org/bot"+botToken+"/sendMessage", strings.NewReader(form.Encode()))
	if err != nil {
		log.Println("send:", scrub(err))
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpc.Do(req)
	if err != nil {
		log.Println("send:", scrub(err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		log.Printf("send: HTTP %d: %s", resp.StatusCode, b)
	}
}

// ---------- внешний IP ----------

func publicIP(ctx context.Context) (string, error) {
	for _, s := range ipServices {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s, nil)
		if err != nil {
			continue
		}
		resp, err := httpc.Do(req)
		if err != nil {
			log.Printf("ip service %s: %v", s, err)
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		addr, err := netip.ParseAddr(strings.TrimSpace(string(b)))
		if err == nil && addr.Is4() {
			return addr.String(), nil
		}
	}
	return "", errors.New("не удалось определить внешний IP")
}

// ---------- cheburcheck ----------

type checkResp struct {
	ID             *string        `json:"id"`
	Target         string         `json:"target"`
	TargetType     string         `json:"target_type"`
	Blocked        bool           `json:"blocked"`
	RknDomain      any            `json:"rkn_domain"`
	ReverseLookup  []any          `json:"reverse_lookup"`
	BlockedSubnets []any          `json:"blocked_subnets"`
	CDNProviders   map[string]any `json:"cdn_providers"`
	Whitelist      any            `json:"whitelist"`
	Geo            map[string]any `json:"geo"`
	Complaints     []struct {
		Date  string `json:"date"`
		Count int    `json:"count"`
	} `json:"complaints"`
}

func check(ctx context.Context, target string) (*checkResp, error) {
	u := apiBase + "/check?" + url.Values{"target": {target}}.Encode()
	var d checkResp
	if err := getJSON(ctx, httpc, u, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func formatCheck(d *checkResp) string {
	var b strings.Builder
	if d.Blocked {
		b.WriteString("🔴 <b>ЗАБЛОКИРОВАН</b>\n")
	} else {
		b.WriteString("🟢 <b>Не в списках блокировок</b>\n")
	}
	fmt.Fprintf(&b, "<b>Цель:</b> <code>%s</code> (%s)\n", esc(d.Target), esc(d.TargetType))

	if present(d.RknDomain) {
		fmt.Fprintf(&b, "<b>Домен РКН:</b> %s\n", esc(fmt.Sprint(d.RknDomain)))
	}
	if len(d.Geo) > 0 {
		keys := make([]string, 0, len(d.Geo))
		for k := range d.Geo {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		vals := []string{}
		for _, k := range keys {
			if v := d.Geo[k]; present(v) {
				vals = append(vals, fmt.Sprint(v))
			}
		}
		if len(vals) > 0 {
			fmt.Fprintf(&b, "<b>Гео:</b> %s\n", esc(strings.Join(vals, ", ")))
		}
	}
	if len(d.ReverseLookup) > 0 {
		fmt.Fprintf(&b, "<b>rDNS:</b> %s\n", esc(joinAny(d.ReverseLookup)))
	}
	if len(d.BlockedSubnets) > 0 {
		fmt.Fprintf(&b, "<b>Заблокированные подсети:</b> %s\n", esc(joinAny(d.BlockedSubnets)))
	}
	if len(d.CDNProviders) > 0 {
		names := make([]string, 0, len(d.CDNProviders))
		for k := range d.CDNProviders {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Fprintf(&b, "<b>CDN:</b> %s\n", esc(strings.Join(names, ", ")))
	}
	if present(d.Whitelist) {
		fmt.Fprintf(&b, "<b>Whitelist:</b> %s\n", esc(fmt.Sprint(d.Whitelist)))
	}
	if len(d.Complaints) > 0 {
		total := 0
		for _, c := range d.Complaints {
			total += c.Count
		}
		fmt.Fprintf(&b, "<b>Жалобы:</b> %d за %d дн.\n", total, len(d.Complaints))
	}
	return strings.TrimSpace(b.String())
}

// ---------- сканеры (SSE) ----------

type probeResult struct {
	ProbeID  any      `json:"probe_id"`
	Region   string   `json:"region"`
	Provider string   `json:"provider"`
	Verdicts []string `json:"verdicts"`
}

func runProbe(ctx context.Context, id string) ([]probeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"/probe/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+probeToken)
	req.Header.Set("Accept", "text/event-stream")

	resp, err := (&http.Client{}).Do(req) // без Client.Timeout: поток живёт долго, лимит — через ctx
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(string(b), 200))
	}

	var results []probeResult
	var event string
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			switch event {
			case "result":
				var r probeResult
				if err := json.Unmarshal([]byte(data), &r); err == nil {
					results = append(results, r)
				}
			case "done":
				return results, nil
			}
		}
	}
	// таймаут/обрыв: отдаём то, что успели собрать
	return results, nil
}

func formatProbe(rs []probeResult) string {
	if len(rs) == 0 {
		return "Сканеры не вернули результатов."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<b>Сканеры (%d):</b>\n", len(rs))
	for _, r := range rs {
		where := strings.Trim(strings.Join([]string{r.Region, r.Provider}, ", "), ", ")
		if where == "" {
			where = "probe " + fmt.Sprint(r.ProbeID)
		}
		v := "?"
		if len(r.Verdicts) > 0 {
			v = strings.Join(r.Verdicts, ", ")
		}
		fmt.Fprintf(&b, "• %s: <code>%s</code>\n", esc(where), esc(v))
	}
	return strings.TrimSpace(b.String())
}

// ---------- команды ----------

const helpText = "/id — показать ID этого чата\n" +
	"/check — проверить внешний IP этого сервера\n" +
	"/check &lt;домен|ip&gt; — проверить другую цель\n" +
	"/probe — то же + сетевые сканеры (нужен CHEBURCHECK_TOKEN)\n" +
	"/ip — показать внешний IP"

func resolveTarget(ctx context.Context, arg string) (string, error) {
	if arg == "" {
		return publicIP(ctx)
	}
	if len(arg) > 253 {
		return "", errors.New("слишком длинная цель")
	}
	return arg, nil
}

func handle(ctx context.Context, m *tgMessage) {
	fields := strings.Fields(m.Text)
	if len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
		return
	}
	cmd := strings.ToLower(strings.SplitN(fields[0], "@", 2)[0])
	arg := ""
	if len(fields) > 1 {
		arg = fields[1]
	}
	chat := m.Chat.ID

	// /id работает в любом чате: нужен, чтобы узнать CHAT_ID при настройке
	if cmd == "/id" {
		send(ctx, chat, "ID этого чата: <code>"+strconv.FormatInt(chat, 10)+"</code>")
		return
	}
	if !allowed[chat] {
		return // из чужих чатов команды игнорируются
	}
	fail := func(err error) { send(ctx, chat, "Ошибка: "+esc(scrub(err))) }

	switch cmd {
	case "/start", "/help":
		send(ctx, chat, helpText)

	case "/ip":
		ip, err := publicIP(ctx)
		if err != nil {
			fail(err)
			return
		}
		send(ctx, chat, "<code>"+esc(ip)+"</code>")

	case "/check":
		target, err := resolveTarget(ctx, arg)
		if err != nil {
			fail(err)
			return
		}
		d, err := check(ctx, target)
		if err != nil {
			fail(err)
			return
		}
		send(ctx, chat, formatCheck(d))

	case "/probe":
		if probeToken == "" {
			send(ctx, chat, "CHEBURCHECK_TOKEN не задан: сканеры требуют токен (заявка на cheburcheck.ru/kb/api).")
			return
		}
		target, err := resolveTarget(ctx, arg)
		if err != nil {
			fail(err)
			return
		}
		d, err := check(ctx, target)
		if err != nil {
			fail(err)
			return
		}
		send(ctx, chat, formatCheck(d)+"\n\n⏳ Запускаю сканеры…")
		if d.ID == nil || *d.ID == "" {
			send(ctx, chat, "Для этой цели сканеры недоступны.")
			return
		}
		rs, err := runProbe(ctx, *d.ID)
		if err != nil {
			fail(err)
			return
		}
		send(ctx, chat, formatProbe(rs))
	}
}

// ---------- периодический мониторинг ----------

type state struct {
	IP      string `json:"ip"`
	Blocked bool   `json:"blocked"`
}

var stateFile = os.Getenv("STATE_FILE") // пусто = состояние только в памяти

func loadState() (state, bool) {
	if stateFile == "" {
		return state{}, false
	}
	b, err := os.ReadFile(stateFile)
	if err != nil {
		return state{}, false
	}
	var s state
	if json.Unmarshal(b, &s) != nil || s.IP == "" {
		return state{}, false
	}
	return s, true
}

func saveState(s state) {
	if stateFile == "" {
		return
	}
	b, _ := json.Marshal(s)
	tmp := stateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		log.Println("saveState:", err)
		return
	}
	if err := os.Rename(tmp, stateFile); err != nil {
		log.Println("saveState:", err)
	}
}

func broadcast(ctx context.Context, text string) {
	for id := range allowed {
		send(ctx, id, text)
	}
}

// monitor раз в CHECK_INTERVAL проверяет внешний IP и пишет в группу только при изменениях.
func monitor(ctx context.Context) {
	interval := time.Hour
	if v := strings.TrimSpace(os.Getenv("CHECK_INTERVAL")); v != "" {
		if v == "off" || v == "0" {
			log.Println("monitor: отключён (CHECK_INTERVAL=" + v + ")")
			return
		}
		if d, err := time.ParseDuration(v); err != nil {
			log.Printf("monitor: CHECK_INTERVAL %q некорректен, использую 1h", v)
		} else {
			interval = d
		}
	}
	if interval < 5*time.Minute {
		interval = 5 * time.Minute // не долбим API чаще
	}
	log.Printf("monitor: проверка каждые %s", interval)

	prev, have := loadState()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		prev, have = tick(ctx, prev, have)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func tick(ctx context.Context, prev state, have bool) (state, bool) {
	ip, err := publicIP(ctx)
	if err != nil {
		log.Println("monitor:", scrub(err))
		return prev, have
	}
	d, err := check(ctx, ip)
	if err != nil {
		log.Println("monitor:", scrub(err))
		return prev, have
	}
	cur := state{IP: ip, Blocked: d.Blocked}
	switch {
	case !have:
		broadcast(ctx, "👁 <b>Мониторинг запущен</b>\n\n"+formatCheck(d))
	case ip != prev.IP:
		broadcast(ctx, fmt.Sprintf("⚠️ <b>IP сменился:</b> <code>%s</code> → <code>%s</code>\n\n%s",
			esc(prev.IP), esc(ip), formatCheck(d)))
	case d.Blocked && !prev.Blocked:
		broadcast(ctx, "🚨 <b>IP попал в блокировку</b>\n\n"+formatCheck(d))
	case !d.Blocked && prev.Blocked:
		broadcast(ctx, "✅ <b>IP больше не в блокировке</b>\n\n"+formatCheck(d))
	default:
		return cur, true // без изменений
	}
	saveState(cur)
	return cur, true
}

// ---------- main ----------

func main() {
	botToken = os.Getenv("BOT_TOKEN")
	probeToken = os.Getenv("CHEBURCHECK_TOKEN")
	for _, s := range strings.Split(os.Getenv("CHAT_ID"), ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			log.Fatalf("некорректный CHAT_ID: %q", s)
		}
		allowed[id] = true
	}
	if botToken == "" || len(allowed) == 0 {
		log.Fatal("нужны переменные BOT_TOKEN и CHAT_ID (ID группы, например -1001234567890)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Println("bot started")
	go monitor(ctx)
	offset := 0
	for ctx.Err() == nil {
		updates, err := getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Println("getUpdates:", scrub(err))
			time.Sleep(5 * time.Second)
			continue
		}
		for _, u := range updates {
			offset = u.UpdateID + 1
			if u.Message != nil {
				go handle(ctx, u.Message) // /probe может идти до 90с — не блокируем опрос
			}
		}
	}
	log.Println("bye")
}
