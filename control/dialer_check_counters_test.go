/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common/consts"
	ob "github.com/daeuniverse/dae/component/outbound"
	componentdialer "github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/sirupsen/logrus"
)

func counterTestOption() *componentdialer.GlobalOption {
	log := logrus.New()
	log.SetOutput(io.Discard)
	return &componentdialer.GlobalOption{Log: log, CheckInterval: time.Minute}
}

func counterTestDialer(t *testing.T, name string) *componentdialer.Dialer {
	t.Helper()
	d := componentdialer.NewDialerContext(context.Background(), direct.SymmetricDirect,
		counterTestOption(), componentdialer.InstanceOption{DisableCheck: true},
		&componentdialer.Property{Property: D.Property{Name: name}})
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func counterTestGroup(t *testing.T, name string, dialers ...*componentdialer.Dialer) *ob.DialerGroup {
	t.Helper()
	annotations := make([]*componentdialer.Annotation, len(dialers))
	for i := range annotations {
		annotations[i] = &componentdialer.Annotation{}
	}
	g := ob.NewDialerGroup(counterTestOption(), name, dialers, annotations,
		ob.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Random},
		func(bool, *componentdialer.NetworkType, bool) {})
	t.Cleanup(func() { _ = g.Close() })
	return g
}

func counterTestPlane(groups ...*ob.DialerGroup) *ControlPlane {
	return &ControlPlane{outbounds: groups}
}

var (
	counterTCP4    = &componentdialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}
	counterTCP4Dns = &componentdialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4, IsDns: true}
)

// addChecks adds n finished checks to the tcp4 collection of d. Only the
// dialer package can run a check synchronously, so this writes the counter.
func addChecks(d *componentdialer.Dialer, n uint64) {
	total := reflect.ValueOf(d).Elem().FieldByName("collections").
		Index(counterTCP4.Index()).Elem().FieldByName("checks").Elem().FieldByName("total")
	if want := reflect.TypeFor[atomic.Uint64](); total.Type() != want {
		panic(fmt.Sprintf("checks.total is %v, want %v", total.Type(), want))
	}
	(*atomic.Uint64)(unsafe.Pointer(total.UnsafeAddr())).Add(n)
}

func requireChecks(t *testing.T, d *componentdialer.Dialer, want uint64) {
	t.Helper()
	for _, typ := range []*componentdialer.NetworkType{counterTCP4, counterTCP4Dns} {
		if total, _ := d.GetCollectionCounters(typ); total != want {
			t.Fatalf("%s total of %q = %d, want %d", typ.String(), d.Property().Name, total, want)
		}
	}
}

func TestShareCheckCountersAcrossReload(t *testing.T) {
	t.Run("totals continue", func(t *testing.T) {
		old, fresh := counterTestDialer(t, "a"), counterTestDialer(t, "a")
		addChecks(old, 3)
		counterTestPlane(counterTestGroup(t, "g", fresh)).
			InheritDialerHealthFrom(counterTestPlane(counterTestGroup(t, "g", old)))
		requireChecks(t, fresh, 3)
		addChecks(fresh, 1)
		requireChecks(t, fresh, 4)
	})

	t.Run("a late check of the old generation counts", func(t *testing.T) {
		old, fresh := counterTestDialer(t, "a"), counterTestDialer(t, "a")
		counterTestPlane(counterTestGroup(t, "g", fresh)).
			InheritDialerHealthFrom(counterTestPlane(counterTestGroup(t, "g", old)))
		addChecks(old, 1)
		requireChecks(t, fresh, 1)
	})

	t.Run("a new node starts from zero", func(t *testing.T) {
		old, fresh := counterTestDialer(t, "a"), counterTestDialer(t, "b")
		addChecks(old, 3)
		counterTestPlane(counterTestGroup(t, "g", fresh)).
			InheritDialerHealthFrom(counterTestPlane(counterTestGroup(t, "g", old)))
		requireChecks(t, fresh, 0)
	})

	t.Run("two nodes with the same name keep their own totals", func(t *testing.T) {
		old1, old2 := counterTestDialer(t, "a"), counterTestDialer(t, "a")
		new1, new2, new3 := counterTestDialer(t, "a"), counterTestDialer(t, "a"), counterTestDialer(t, "a")
		addChecks(old1, 3)
		addChecks(old2, 5)
		newGroup := counterTestGroup(t, "g", new1, new2, new3)
		oldGroup := counterTestGroup(t, "g", old1, old2)
		// nil entries and dialers without a property are not an occurrence.
		newDialers, oldDialers := newGroup.Dialers, oldGroup.Dialers
		// Group Close cannot take these entries, so remove them first.
		t.Cleanup(func() { newGroup.Dialers, oldGroup.Dialers = newDialers, oldDialers })
		newGroup.Dialers = append([]*componentdialer.Dialer{nil, {}}, newGroup.Dialers...)
		oldGroup.Dialers = append([]*componentdialer.Dialer{{}, nil}, oldGroup.Dialers...)
		counterTestPlane(newGroup).InheritDialerHealthFrom(counterTestPlane(oldGroup))
		requireChecks(t, new1, 3)
		requireChecks(t, new2, 5)
		requireChecks(t, new3, 0)
	})

	t.Run("one object in two groups keeps the first pairing", func(t *testing.T) {
		oldG, oldH, fresh := counterTestDialer(t, "a"), counterTestDialer(t, "a"), counterTestDialer(t, "a")
		addChecks(oldG, 3)
		addChecks(oldH, 5)
		counterTestPlane(counterTestGroup(t, "g", fresh), counterTestGroup(t, "h", fresh)).
			InheritDialerHealthFrom(counterTestPlane(counterTestGroup(t, "g", oldG), counterTestGroup(t, "h", oldH)))
		requireChecks(t, fresh, 3)
	})

	t.Run("two new objects do not both get one old object", func(t *testing.T) {
		old := counterTestDialer(t, "a")
		newG, newH := counterTestDialer(t, "a"), counterTestDialer(t, "a")
		addChecks(old, 3)
		counterTestPlane(counterTestGroup(t, "g", newG), counterTestGroup(t, "h", newH)).
			InheritDialerHealthFrom(counterTestPlane(counterTestGroup(t, "g", old), counterTestGroup(t, "h", old)))
		requireChecks(t, newG, 3)
		requireChecks(t, newH, 0)
	})

	t.Run("a given away Nth node does not take the next one", func(t *testing.T) {
		shared, oldNext := counterTestDialer(t, "a"), counterTestDialer(t, "a")
		newG, newH := counterTestDialer(t, "a"), counterTestDialer(t, "a")
		addChecks(shared, 3)
		addChecks(oldNext, 5)
		counterTestPlane(counterTestGroup(t, "g", newG), counterTestGroup(t, "h", newH)).
			InheritDialerHealthFrom(counterTestPlane(counterTestGroup(t, "g", shared), counterTestGroup(t, "h", shared, oldNext)))
		requireChecks(t, newH, 0)
	})

	t.Run("a different check config still shares", func(t *testing.T) {
		old, fresh := counterTestDialer(t, "a"), counterTestDialer(t, "a")
		fresh.TcpCheckOptionRaw.Method = "GET"
		if dialerHealthCheckConfigEqual(fresh, old) {
			t.Fatal("the check config must differ")
		}
		addChecks(old, 3)
		counterTestPlane(counterTestGroup(t, "g", fresh)).
			InheritDialerHealthFrom(counterTestPlane(counterTestGroup(t, "g", old)))
		requireChecks(t, fresh, 3)
	})
}

func TestUdpTaskPoolCount(t *testing.T) {
	p := NewUdpTaskPool()
	p.queues.Store(UdpFlowKey{}, &UdpTaskQueue{})
	if got := p.Count(); got != 1 {
		t.Fatalf("Count = %d, want 1", got)
	}
}
