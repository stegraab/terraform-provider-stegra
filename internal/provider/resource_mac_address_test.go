package provider

import (
	"net"
	"testing"
)

func TestGenerateMACAddressProducesLocallyAdministeredUnicast(t *testing.T) {
	t.Parallel()
	for range 32 {
		address, err := generateMACAddress()
		if err != nil {
			t.Fatal(err)
		}
		mac, err := net.ParseMAC(address)
		if err != nil || len(mac) != 6 || mac[0]&0x03 != 0x02 {
			t.Fatalf("expected a 48-bit locally administered unicast address, got %q", address)
		}
	}
}

func TestParseMACAddressForImport(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ input, want string }{
		{"02:AB:CD:00:00:01", "02:ab:cd:00:00:01"},
		{"50:6B:8D:00:00:01", "50:6b:8d:00:00:01"}, // Existing hardware address.
		{"01:00:5e:00:00:01", ""},                  // Multicast.
		{"ff:ff:ff:ff:ff:ff", ""},                  // Broadcast.
		{"00:00:00:00:00:00", ""},
		{"02:00:00:00:00:00:00:01", ""}, // EUI-64.
		{"not a MAC address", ""},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := parseMACAddress(tc.input)
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
