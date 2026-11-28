// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"ironwatch/internal/store"
)

// Site collectors run the same request engine ("ironwatch-runner") for instances
// assigned to them: they fetch their assignments, poll the devices in their
// network and send the results back. Tenant and assignment are checked by the core.

// RemoteInstance is what a collector needs to poll one instance (settings decrypted).
type RemoteInstance struct {
	ID          int64   `json:"id"`
	ExtensionID string  `json:"extensionId"`
	Name        string  `json:"name"`
	Interval    int     `json:"intervalSeconds"`
	Device      *Device `json:"device"`
	Values      Values  `json:"values"`
}

// RemoteConfig is the answer to GET /agent/extensions.
type RemoteConfig struct {
	Instances []RemoteInstance `json:"instances"`
}

// RemoteResult is a poll result sent by a collector.
type RemoteResult struct {
	InstanceID int64           `json:"instanceId"`
	Up         bool            `json:"up"`
	DurationMs int64           `json:"durationMs"`
	Samples    []Sample        `json:"samples"`
	Requests   []RequestResult `json:"requests"`
}

// MaxRemoteSamples limits one result upload.
const MaxRemoteSamples = 20000

func collectorKey(tenant, collector string) string { return tenant + "/" + collector }

// ConfigFor lists the enabled instances assigned to a collector of a tenant.
func (m *Manager) ConfigFor(ctx context.Context, tenant, collector string) (RemoteConfig, error) {
	list, err := m.st.ListExtensionInstances(ctx)
	if err != nil {
		return RemoteConfig{}, err
	}
	out := RemoteConfig{Instances: []RemoteInstance{}}
	for _, inst := range list {
		if inst.Collector != collector || inst.TenantSlug != tenant || !inst.Enabled {
			continue
		}
		man, ok := m.Active(inst.ExtensionID)
		if !ok || man.Device == nil {
			continue
		}
		v, err := m.Values(man, inst)
		if err != nil {
			m.log.Warn("extension settings not decrypted", "instance", inst.Name, "err", err)
			continue
		}
		out.Instances = append(out.Instances, RemoteInstance{
			ID: inst.ID, ExtensionID: man.ID, Name: inst.Name,
			Interval: int(time.Duration(man.Device.Collect.Interval).Seconds()), Device: man.Device, Values: v,
		})
	}
	return out, nil
}

// ErrNotAssigned means the result is for an instance the collector does not own.
var ErrNotAssigned = errors.New("instance not assigned to this collector")

// AcceptResult stores a result from a collector after checking tenant and assignment.
func (m *Manager) AcceptResult(ctx context.Context, tenant, collector string, r RemoteResult) error {
	inst, err := m.st.ExtensionInstanceByID(ctx, r.InstanceID)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotAssigned
	}
	if err != nil {
		return err
	}
	if inst.Collector == "" || inst.Collector != collector || inst.TenantSlug != tenant || !inst.Enabled {
		return ErrNotAssigned
	}
	man, ok := m.Active(inst.ExtensionID)
	if !ok || man.Device == nil {
		return ErrNotAssigned
	}
	if len(r.Samples) > MaxRemoteSamples {
		r.Samples = r.Samples[:MaxRemoteSamples]
	}
	if r.Samples == nil {
		r.Samples = []Sample{}
	}
	m.Record(ctx, man, inst, Result{Up: r.Up, Samples: r.Samples, Requests: r.Requests, Duration: time.Duration(r.DurationMs) * time.Millisecond}, nil)
	return nil
}

// Job is a "Test connection" run on a site collector.
type Job struct {
	ID       string         `json:"id"`
	Instance RemoteInstance `json:"instance"`
	key      string
	created  time.Time
	done     chan Result
}

const jobTimeout = 45 * time.Second

// TestRemote queues a test for the instance's collector and waits for its answer.
func (m *Manager) TestRemote(ctx context.Context, man *Manifest, inst store.ExtensionInstance) (Result, error) {
	v, err := m.Values(man, inst)
	if err != nil {
		return Result{}, err
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	job := &Job{
		ID:       hex.EncodeToString(b),
		Instance: RemoteInstance{ID: inst.ID, ExtensionID: man.ID, Name: inst.Name, Device: man.Device, Values: v},
		key:      collectorKey(inst.TenantSlug, inst.Collector),
		created:  time.Now(),
		done:     make(chan Result, 1),
	}
	m.jobMu.Lock()
	m.jobs[job.key] = append(m.jobs[job.key], job)
	m.waiting[job.ID] = job
	m.jobMu.Unlock()
	defer func() {
		m.jobMu.Lock()
		delete(m.waiting, job.ID)
		q := m.jobs[job.key]
		for i, j := range q {
			if j == job {
				m.jobs[job.key] = append(q[:i], q[i+1:]...)
				break
			}
		}
		m.jobMu.Unlock()
	}()
	t := time.NewTimer(jobTimeout)
	defer t.Stop()
	select {
	case res := <-job.done:
		return res, nil
	case <-t.C:
		return Result{}, fmt.Errorf("collector %q did not answer within %s – is it running and up to date?", inst.Collector, jobTimeout)
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}

// TakeJobs hands the pending tests of a collector to it (each job only once).
func (m *Manager) TakeJobs(tenant, collector string) []*Job {
	key := collectorKey(tenant, collector)
	m.jobMu.Lock()
	defer m.jobMu.Unlock()
	out := m.jobs[key]
	delete(m.jobs, key)
	if out == nil {
		out = []*Job{}
	}
	return out
}

// FinishJob delivers a collector's test result to the waiting request.
func (m *Manager) FinishJob(tenant, collector, id string, r RemoteResult) error {
	m.jobMu.Lock()
	job, ok := m.waiting[id]
	m.jobMu.Unlock()
	if !ok || job.key != collectorKey(tenant, collector) {
		return ErrNotAssigned
	}
	if r.Samples == nil {
		r.Samples = []Sample{}
	}
	select {
	case job.done <- Result{Up: r.Up, Samples: r.Samples, Requests: r.Requests, Duration: time.Duration(r.DurationMs) * time.Millisecond}:
	default:
	}
	return nil
}
