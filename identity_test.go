package main

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateJSONDepth(t *testing.T) {
	tests := []struct {
		name     string
		json     string
		maxDepth int
		wantErr  bool
	}{
		{
			name:     "empty object",
			json:     `{}`,
			maxDepth: 32,
			wantErr:  false,
		},
		{
			name:     "simple object",
			json:     `{"key": "value"}`,
			maxDepth: 32,
			wantErr:  false,
		},
		{
			name:     "nested at limit",
			json:     `{"a":{"b":{}}}`,
			maxDepth: 3,
			wantErr:  false,
		},
		{
			name:     "nested over limit",
			json:     `{"a":{"b":{"c":{}}}}`,
			maxDepth: 3,
			wantErr:  true,
		},
		{
			name:     "array nesting",
			json:     `[[[[]]]]`,
			maxDepth: 3,
			wantErr:  true,
		},
		{
			name:     "mixed nesting",
			json:     `{"a":[{"b":[]}]}`,
			maxDepth: 4,
			wantErr:  false,
		},
		{
			name:     "brackets in string",
			json:     `{"key": "{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{"}`,
			maxDepth: 32,
			wantErr:  false,
		},
		{
			name:     "escaped quote in string",
			json:     `{"key": "value with \" quote and {{{"}`,
			maxDepth: 32,
			wantErr:  false,
		},
		{
			name:     "escaped backslash before bracket",
			json:     `{"path": "C:\\{data}"}`,
			maxDepth: 32,
			wantErr:  false,
		},
		{
			name:     "deeply nested attack",
			json:     strings.Repeat(`{"a":`, 50) + `{}` + strings.Repeat(`}`, 50),
			maxDepth: 32,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateJSONDepth([]byte(tt.json), tt.maxDepth)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateJSONDepth() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr && !errors.Is(err, ErrJSONTooDeep) {
				t.Errorf("validateJSONDepth() error = %v, want ErrJSONTooDeep", err)
			}
		})
	}
}
