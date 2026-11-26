package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/users"
	"intelligence-platform/pkg/email"
)

type DeliveryConfig struct {
	Email            email.Sender
	TelegramBotToken string
	AppBaseURL       string
	HTTPClient       *http.Client
}

func (s *Service) deliverPending(ctx context.Context) error {
	cur, err := s.db.Collection("workspace_notifications").Find(ctx, bson.M{"delivery_status": bson.M{"$nin": bson.A{"delivered", "skipped"}}, "delivery_attempts": bson.M{"$lt": 3}}, options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}}).SetLimit(50))
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var n Notification
		if err := cur.Decode(&n); err != nil {
			return err
		}
		recipient, recipientErr := s.recipient(ctx, n.UserID)
		active := false
		if recipientErr == nil {
			active, recipientErr = s.activeNotification(ctx, n, recipient, time.Now().UTC())
		}
		var prefs NotificationPreferences
		if recipientErr == nil && active {
			_ = s.db.Collection("workspace_notification_preferences").FindOne(ctx, bson.M{"_id": n.UserID}).Decode(&prefs)
		}
		status, message := "skipped", ""
		if prefs.EmailEnabled || prefs.TelegramEnabled {
			status = "delivered"
			body := s.deliveryText(n)
			if prefs.EmailEnabled {
				var user users.User
				_, emailDisabled := s.delivery.Email.(*email.NoopSender)
				if err := s.db.Collection("users").FindOne(ctx, bson.M{"_id": n.UserID, "status": "active"}).Decode(&user); err != nil || s.delivery.Email == nil || emailDisabled || s.delivery.Email.Send(user.Email, "Ko‘z: "+n.Title, body) != nil {
					status, message = "failed", "email delivery failed"
				}
			}
			if prefs.TelegramEnabled {
				if err := s.sendTelegram(ctx, prefs.TelegramChatID, body); err != nil {
					status, message = "failed", err.Error()
				}
			}
		}
		set := bson.M{"delivery_status": status, "delivery_error": message}
		update := bson.M{"$set": set, "$inc": bson.M{"delivery_attempts": 1}}
		if status == "delivered" || status == "skipped" {
			now := time.Now().UTC()
			set["delivered_at"] = now
		}
		_, _ = s.db.Collection("workspace_notifications").UpdateOne(ctx, bson.M{"_id": n.ID}, update)
	}
	return cur.Err()
}

func (s *Service) deliveryText(n Notification) string {
	base := strings.TrimRight(s.delivery.AppBaseURL, "/")
	if base == "" {
		base = "http://localhost:3001"
	}
	if n.Kind == "search_match" {
		return fmt.Sprintf("%s\n%s\n%s/entity/%s", notificationKindLabel(n.Kind), n.Title, base, url.PathEscape(n.SubjectID))
	}
	return fmt.Sprintf("%s\n%s\n%s/workbench?case=%s", notificationKindLabel(n.Kind), n.Title, base, url.QueryEscape(n.CaseID))
}

func notificationKindLabel(kind string) string {
	switch kind {
	case "case_due":
		return "Case muddati yaqin yoki o‘tgan"
	case "escalation":
		return "Kechikkan vazifa bo‘yicha eskalatsiya"
	case "search_match":
		return "Saqlangan qidiruvga mos yangi obyekt"
	case "mention":
		return "Siz izohda eslatildingiz"
	case "review":
		return "Tekshiruv kutilmoqda"
	case "overdue":
		return "Vazifa muddati o‘tgan"
	default:
		return "Vazifa muddati yaqinlashmoqda"
	}
}

func (s *Service) sendTelegram(ctx context.Context, chatID, text string) error {
	if strings.TrimSpace(s.delivery.TelegramBotToken) == "" {
		return fmt.Errorf("telegram bot is not configured")
	}
	payload, _ := json.Marshal(map[string]string{"chat_id": chatID, "text": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+s.delivery.TelegramBotToken+"/sendMessage", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := s.delivery.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram returned %d", resp.StatusCode)
	}
	return nil
}
