package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

const (
	// notifyQueueSize bounds the number of pending Slack notifications.
	notifyQueueSize = 64
	// notifyBatchSize bounds how many queued events one delivery pass folds
	// into a single message per IP/outcome.
	notifyBatchSize = 64
	// defaultNotifyCoalesceWindow is the minimum interval between Slack
	// messages for the same IP + outcome.
	defaultNotifyCoalesceWindow = 5 * time.Minute
	// notifyMaxKeys caps the coalescing tables so they cannot grow without
	// bound under a flood of distinct IPs.
	notifyMaxKeys = 1024
)

type notifyEvent struct {
	ip       string
	unlocked bool
}

func (e notifyEvent) key() string {
	if e.unlocked {
		return e.ip + "|unlocked"
	}
	return e.ip + "|failed"
}

// text renders the Slack message, noting how many identical events were folded
// into it and how many were suppressed by the coalescing window.
func (e notifyEvent) text(count, suppressed int) string {
	text := e.ip + " incorrect password"
	if e.unlocked {
		text = e.ip + " unlocked"
	}
	if count > 1 {
		text += fmt.Sprintf(" (x%d)", count)
	}
	if suppressed > 0 {
		text += fmt.Sprintf(" (+%d suppressed)", suppressed)
	}
	return text
}

// startNotifier starts the single Slack notification worker. Safe to call more
// than once.
func (h *Handlers) startNotifier() {
	h.notifyOnce.Do(func() {
		ch := make(chan notifyEvent, notifyQueueSize)
		h.notifyCh = ch
		go h.notifyLoop(ch)
	})
}

// notify queues a Slack notification (if configured) for a successful unlock
// or an incorrect password attempt. It never blocks and never starts a
// goroutine per call: a failed unlock used to spawn an unbounded goroutine and
// outbound Slack POST each, so a password-guessing burst could pile up both.
// Duplicates for the same IP and outcome are coalesced by the worker, and a
// full queue drops the notification instead of growing memory.
func (h *Handlers) notify(ip string, unlocked bool) {
	if h.slackWebhook == "" || ip == "" {
		return
	}
	h.startNotifier()
	select {
	case h.notifyCh <- notifyEvent{ip: ip, unlocked: unlocked}:
	default:
		log.Printf("Dropping Slack notification for %s: queue full", ip)
	}
}

// notifyLoop is the single notification worker: it receives queued events,
// folds anything already waiting into the same pass, and delivers at most one
// Slack POST per IP + outcome per coalesce window.
func (h *Handlers) notifyLoop(ch <-chan notifyEvent) {
	lastSent := make(map[string]time.Time)
	suppressed := make(map[string]int)
	for {
		first, ok := <-ch
		if !ok {
			return
		}
		h.deliverNotify(h.drainNotify(ch, first), lastSent, suppressed)
	}
}

// drainNotify collects the first event plus everything already queued, so a
// burst of failed unlocks becomes a single message per IP instead of one POST
// per attempt.
func (h *Handlers) drainNotify(ch <-chan notifyEvent, first notifyEvent) []notifyEvent {
	batch := make([]notifyEvent, 0, 8)
	batch = append(batch, first)
	for len(batch) < notifyBatchSize {
		select {
		case ev, ok := <-ch:
			if !ok {
				return batch
			}
			batch = append(batch, ev)
		default:
			return batch
		}
	}
	return batch
}

func (h *Handlers) deliverNotify(batch []notifyEvent, lastSent map[string]time.Time, suppressed map[string]int) {
	now := time.Now()
	window := h.notifyCoalesceWindow
	if window <= 0 {
		window = defaultNotifyCoalesceWindow
	}

	counts := make(map[string]int, len(batch))
	order := make([]notifyEvent, 0, len(batch))
	for _, ev := range batch {
		key := ev.key()
		if counts[key] == 0 {
			order = append(order, ev)
		}
		counts[key]++
	}

	if len(lastSent) >= notifyMaxKeys {
		for key, sentAt := range lastSent {
			if now.Sub(sentAt) >= window {
				delete(lastSent, key)
				delete(suppressed, key)
			}
		}
	}

	for _, ev := range order {
		key := ev.key()
		if sentAt, ok := lastSent[key]; ok && now.Sub(sentAt) < window {
			suppressed[key] += counts[key]
			log.Printf("Coalescing Slack notification for %s (%d more within %s)", ev.ip, counts[key], window)
			continue
		}
		if _, known := lastSent[key]; !known && len(lastSent) >= notifyMaxKeys {
			// Coalescing table is full of recent entries: drop rather than
			// grow memory.
			log.Printf("Dropping Slack notification for %s: coalescing table full", ev.ip)
			continue
		}
		lastSent[key] = now
		h.sendSlack(ev.text(counts[key], suppressed[key]))
		delete(suppressed, key)
	}
}

func (h *Handlers) sendSlack(text string) {
	payload := map[string]string{"text": text}
	data, err := json.Marshal(payload)
	if err != nil {
		log.Printf("Failed to marshal Slack payload: %v", err)
		return
	}

	client := h.httpClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Post(h.slackWebhook, "application/json", bytes.NewReader(data))
	if resp != nil {
		resp.Body.Close()
	}
	if err != nil {
		log.Printf("Failed to send Slack notification: %v", err)
	}
}
