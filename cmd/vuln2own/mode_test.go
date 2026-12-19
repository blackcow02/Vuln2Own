package main

import "testing"

func TestModeForArgs(t *testing.T) {
	cases := []struct {
		args    []string
		desktop bool
		want    runMode
		wantErr bool
	}{
		{nil, true, modeDesktop, false},
		{nil, false, modeServe, false},
		{[]string{"serve"}, true, modeServe, false},
		{[]string{"desktop"}, true, modeDesktop, false},
		{[]string{"desktop"}, false, 0, true},
		{[]string{"version"}, false, modeVersion, false},
		{[]string{"--version"}, true, modeVersion, false},
		{[]string{"bogus"}, false, 0, true},
	}
	for _, c := range cases {
		got, err := modeForArgs(c.args, c.desktop)
		if c.wantErr {
			if err == nil {
				t.Errorf("modeForArgs(%v, %v) = %v, want error", c.args, c.desktop, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("modeForArgs(%v, %v) = %v, %v; want %v", c.args, c.desktop, got, err, c.want)
		}
	}
}
