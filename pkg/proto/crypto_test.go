package proto

import (
	"testing"
	"time"
)

func TestHandshakeAndAntiReplay(t *testing.T) {
	privHex, pubHex, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	pskHex, err := GenerateUserPSKHex()
	if err != nil {
		t.Fatal(err)
	}

	srvPriv, err := ParseX25519Priv(privHex)
	if err != nil {
		t.Fatal(err)
	}
	srvPub, err := ParseX25519Pub(pubHex)
	if err != nil {
		t.Fatal(err)
	}
	psk, uid, err := ParseUserPSK(pskHex)
	if err != nil {
		t.Fatal(err)
	}

	reg, err := NewUserRegistry([]UserConfig{{Name: "test", PSKHex: pskHex}})
	if err != nil {
		t.Fatal(err)
	}
	replay := NewNonceCache()

	pkt, c2s, s2c, hsKey, nonce, err := BuildClientHandshake(srvPub, psk, uid, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	srvKeys, ack, err := VerifyClientHandshake(pkt, srvPriv, reg, replay)
	if err != nil {
		t.Fatalf("expected valid handshake, got %v", err)
	}
	if srvKeys.UserName != "test" {
		t.Fatalf("unexpected user: %s", srvKeys.UserName)
	}

	cliKeys, err := OpenServerAck(ack, hsKey, c2s, s2c, pkt[:EphPubSize], nonce)
	if err != nil || cliKeys.C2S == nil || cliKeys.S2C == nil {
		t.Fatalf("expected valid server ack, got %v", err)
	}

	// Повторный пакет должен отбиваться anti-replay защитой
	if _, _, err := VerifyClientHandshake(pkt, srvPriv, reg, replay); err != ErrReplay {
		t.Fatalf("expected ErrReplay, got %v", err)
	}

	// Битый/чужой пакет должен отбиваться
	bad := append([]byte(nil), pkt...)
	bad[10] ^= 0xff
	if _, _, err := VerifyClientHandshake(bad, srvPriv, reg, replay); err == nil {
		t.Fatal("expected tampered packet to fail")
	}
}
