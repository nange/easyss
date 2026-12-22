package util

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSubDomains(t *testing.T) {
	tests := []struct {
		domain string
		want   []string
	}{
		{"", nil},
		{"com", nil},
		{"example.com", nil},
		{"a.example.com", []string{"example.com"}},
		{"www.example.com", []string{"example.com"}},
		{"b.a.example.com", []string{"a.example.com", "example.com"}},
		{"a.b.example.com", []string{"b.example.com", "example.com"}},
		{"c.b.a.example.com", []string{"b.a.example.com", "a.example.com", "example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.domain, func(t *testing.T) {
			{
				got := SubDomains(tt.domain)
				assert.True(t, slices.Equal(got, tt.want), "SubDomains(%q) = %v, want %v", tt.domain, got, tt.want)
			}
		})
	}
}
