package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		wantOut string
		wantErr error
		anyErr  bool
	}{
		{name: "без аргументов печатает справку", args: nil, wantOut: "Использование"},
		{name: "version", args: []string{"version"}, wantOut: "dev"},
		{name: "нереализованная команда analyze", args: []string{"analyze"}, wantErr: errNotImplemented},
		{name: "нереализованная команда serve", args: []string{"serve"}, wantErr: errNotImplemented},
		{name: "неизвестная команда", args: []string{"foo"}, anyErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var out, errOut bytes.Buffer
			err := run(t.Context(), tt.args, &out, &errOut)

			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("ошибка = %v, ожидалась %v", err, tt.wantErr)
				}
			case tt.anyErr:
				if err == nil {
					t.Fatal("ожидалась ошибка")
				}
			default:
				if err != nil {
					t.Fatalf("неожиданная ошибка: %v", err)
				}
				if !strings.Contains(out.String(), tt.wantOut) {
					t.Fatalf("вывод %q не содержит %q", out.String(), tt.wantOut)
				}
			}
		})
	}
}
