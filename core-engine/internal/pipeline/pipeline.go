// Package pipeline wires the detection fanout used by cmd/server: reactor
// enforcement, SIEM forwarding and alert notifications — with red-team
// suppression gating (v1.3.0).
//
// A SUPPRESSED detection (authorized red-team drill, mute_alerts) keeps full
// internal recording — correlation, scoring, forensic bundles, enforcement
// state — but NO external integration fires: no SIEM frames, no Slack /
// Discord / Teams / webhook alerts, no signed detection webhooks, no
// Cloudflare edge pushes. Analysts see the SUPPRESSED badge on the radar
// explaining why the room stayed quiet.
package pipeline

import (
	"fmt"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/forwarder"
	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/notifier"
	"github.com/miragegate/miragegate/core-engine/internal/reactor"
)

// Fanout dispatches one Detection to every integrated subsystem. Nil
// components are skipped, so partial wiring is safe.
type Fanout struct {
	Engine *reactor.Engine
	Fwd    *forwarder.Forwarder
	Ntf    *notifier.Notifier
}

// New builds the fanout.
func New(engine *reactor.Engine, fwd *forwarder.Forwarder, ntf *notifier.Notifier) *Fanout {
	return &Fanout{Engine: engine, Fwd: fwd, Ntf: ntf}
}

// Handle is the correlator's onDetection callback.
func (p *Fanout) Handle(d model.Detection) {
	if p.Engine != nil {
		// The engine mutes signed webhooks + Cloudflare pushes itself when
		// d.Suppressed, but keeps map/status enforcement internal.
		p.Engine.Handle(d)
	}

	if d.Suppressed {
		// Authorized red-team drill: internal evidence is already sealed;
		// external alerts stay muted.
		return
	}

	kind := "detection"
	alertKind := "confirmed"
	if d.Confirmed {
		kind = "canary"
		alertKind = "canary"
	}
	detail := fmt.Sprintf("behavioral score %d crossed the detection threshold", d.Score)
	if d.Confirmed {
		detail = "canary credential/callback hit — instant confirmation"
	}
	now := time.Now().UTC()

	if p.Fwd != nil {
		p.Fwd.Emit(forwarder.Event{
			Timestamp: now, Kind: kind,
			ActorKey: d.ActorKey, Score: d.Score, Status: d.Status,
			Confirmed: d.Confirmed, IPs: d.IPs, Factors: d.Factors,
			BundleID: d.BundleID, Detail: detail,
		})
	}
	if p.Ntf != nil {
		p.Ntf.Notify(notifier.Alert{
			Kind: alertKind, ActorKey: d.ActorKey, Score: d.Score,
			Status: d.Status, IPs: d.IPs, Factors: d.Factors,
			BundleID: d.BundleID, Detail: detail, Timestamp: now,
		})
	}
}
