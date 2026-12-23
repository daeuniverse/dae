/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

// Package metrics collects the Prometheus metrics of dae.
package metrics

import "github.com/daeuniverse/dae/control"

// State resolves the control plane that currently serves traffic. It is asked
// on every scrape, so a reload needs no notification.
type State struct {
	plane func() *control.ControlPlane
}

func NewState(plane func() *control.ControlPlane) *State {
	return &State{plane: plane}
}

func (s *State) GetControlPlane() *control.ControlPlane {
	return s.plane()
}
