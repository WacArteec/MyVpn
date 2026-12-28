package vless

import "strings"

// DomainPreset contains suffixes, never a wildcard for all of google.com.
type DomainPreset struct{ Name, Label, Domains string }

func DomainPresets() []DomainPreset {
	return []DomainPreset{
		{"openai", "ChatGPT и OpenAI", "chatgpt.com openai.com oaistatic.com oaiusercontent.com"},
		{"anthropic", "Claude и Anthropic", "claude.ai claude.com anthropic.com claudeusercontent.com"},
		{"gemini", "Gemini и AI Studio", "gemini.google.com aistudio.google.com generativelanguage.googleapis.com alkalimakersuite-pa.clients6.google.com"},
		{"auth", "Вход Google для всех сервисов", "accounts.google.com oauth2.googleapis.com"},
	}
}

func MergeDomains(raw string, selected []string) []string {
	for _, preset := range DomainPresets() {
		for _, key := range selected {
			if key == preset.Name {
				raw += " " + preset.Domains
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, domain := range strings.Fields(strings.ToLower(raw)) {
		domain = strings.TrimSuffix(domain, ".")
		if !seen[domain] {
			seen[domain] = true
			out = append(out, domain)
		}
	}
	return out
}
