// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

// RabbitMQ 4.1 management API, answers shaped as in the HTTP API reference: three nodes (one with a memory alarm
// and a partition, one not running) and queues of all types.
func TestRabbitMQPackage(t *testing.T) {
	files := map[string]string{"/api/overview": "overview.json", "/api/nodes": "nodes.json", "/api/queues": "queues.json"}
	queries := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "ironwatch" || p != "s3cret" {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"error":"not_authorized","reason":"Not_Authorized"}`, http.StatusUnauthorized)
			return
		}
		f, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		queries[r.URL.Path] = r.URL.Query().Get("columns")
		data, err := os.ReadFile("testdata/rabbitmq/" + f)
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	d := loadPackage(t, "rabbitmq.yaml")
	values := Values{"url": srv.URL, "username": "ironwatch", "password": "s3cret", "skip_tls_verify": "false"}

	res := Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %s %s", r.ID, r.Error, r.Warning)
		}
	}
	if !strings.Contains(queries["/api/queues"], "messages_ready") || !strings.Contains(queries["/api/nodes"], "partitions") {
		t.Errorf("columns: %v", queries)
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"rabbitmq_info", []string{"version", "4.1.4", "cluster", "rabbit@rabbit01", "erlang_version", "27.3.4"}, 1},
		{"rabbitmq_queues", nil, 5},
		{"rabbitmq_consumers", nil, 11},
		{"rabbitmq_messages_ready", nil, 15230},
		{"rabbitmq_messages_unacked", nil, 222},
		{"rabbitmq_publish_rate", nil, 42},
		{"rabbitmq_node_running", []string{"node", "rabbit@rabbit01"}, 1},
		{"rabbitmq_node_running", []string{"node", "rabbit@rabbit03"}, 0},
		{"rabbitmq_node_mem_alarm", []string{"node", "rabbit@rabbit01"}, 0},
		{"rabbitmq_node_mem_alarm", []string{"node", "rabbit@rabbit02"}, 1},
		{"rabbitmq_node_disk_free_alarm", []string{"node", "rabbit@rabbit02"}, 0},
		{"rabbitmq_node_partitions", []string{"node", "rabbit@rabbit01"}, 0},
		{"rabbitmq_node_partitions", []string{"node", "rabbit@rabbit02"}, 1},
		{"rabbitmq_node_fd_used", []string{"node", "rabbit@rabbit02"}, 901},
		{"rabbitmq_node_fd_total", []string{"node", "rabbit@rabbit02"}, 1024},
		{"rabbitmq_node_mem_limit_bytes", []string{"node", "rabbit@rabbit01"}, 3301230182},
		{"rabbitmq_node_uptime_seconds", []string{"node", "rabbit@rabbit02"}, 86400},
		{"rabbitmq_queue_messages_ready", []string{"vhost", "billing", "queue", "invoices.pdf", "type", "classic"}, 15200},
		{"rabbitmq_queue_messages_unacked", []string{"vhost", "/", "queue", "orders"}, 200},
		{"rabbitmq_queue_consumers", []string{"vhost", "billing", "queue", "invoices.pdf"}, 0},
		{"rabbitmq_queue_consumers", []string{"queue", "telemetry", "type", "stream"}, 0},
		{"rabbitmq_queue_available", []string{"queue", "orders"}, 1},
		{"rabbitmq_queue_available", []string{"queue", "events"}, 0},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	// a node that is not running reports no other values (and no warning)
	if _, ok := sampleBy(res, "rabbitmq_node_mem_alarm", "node", "rabbit@rabbit03"); ok {
		t.Error("stopped node must not report a memory alarm value")
	}
	// a stream has no messages_ready
	if _, ok := sampleBy(res, "rabbitmq_queue_messages_ready", "queue", "telemetry"); ok {
		t.Error("stream must not report messages_ready")
	}

	values["password"] = "wrong"
	res = Poll(context.Background(), d, values)
	if res.Up || !strings.Contains(res.Requests[0].Error, "login refused") {
		t.Fatalf("wrong password: %+v", res.Requests)
	}
}

// kafka_exporter 1.11 metrics page (names and labels as in its source): two brokers, a topic with a partition
// without leader, under-replicated partitions and a consumer group without members.
func TestKafkaPackage(t *testing.T) {
	data, err := os.ReadFile("testdata/kafka/metrics.txt")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	raw, err := os.ReadFile("../../../extensions/kafka.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	res := Poll(context.Background(), m.Device, Values{"url": srv.URL})
	if !res.Up || res.Requests[0].Error != "" {
		t.Fatalf("down: %+v", res.Requests)
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"kafka_brokers", nil, 2},
		{"kafka_broker_info", []string{"id", "2", "address", "kafka-2.example.local:9092"}, 1},
		{"kafka_topic_partitions", []string{"topic", "payments"}, 2},
		{"kafka_topic_partition_leader", []string{"topic", "orders", "partition", "1"}, 2},
		{"kafka_topic_partition_under_replicated_partition", []string{"topic", "orders", "partition", "1"}, 1},
		{"kafka_consumergroup_lag_sum", []string{"consumergroup", "search-indexer", "topic", "orders"}, 35995},
		{"kafka_consumergroup_members", []string{"consumergroup", "search-indexer"}, 0},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	// payments/1 has no leader: the exporter leaves out its leader series, which the package counts as offline
	if _, ok := sampleBy(res, "kafka_topic_partition_leader", "topic", "payments", "partition", "1"); ok {
		t.Error("payments/1 must have no leader series")
	}
	// include keeps only what the package uses: no runtime, offset, replica or per-partition lag series
	inc := regexp.MustCompile(m.Device.Collect.Requests[0].Include)
	for _, s := range res.Samples {
		if !inc.MatchString(s.Name) {
			t.Errorf("unexpected series %s", s.Name)
		}
	}
	// every query of the package refers only to metrics the request keeps
	used := regexp.MustCompile(`kafka_[a-z_]+`)
	for _, q := range packageQueries(m) {
		for _, name := range used.FindAllString(q, -1) {
			if !inc.MatchString(name) {
				t.Errorf("query %q uses %s, which include drops", q, name)
			}
		}
	}

	srv.Close()
	res = Poll(context.Background(), m.Device, Values{"url": srv.URL})
	if res.Up || res.Requests[0].Error == "" {
		t.Errorf("closed exporter: %+v", res.Requests)
	}
}

// packageQueries are all PromQL queries of a package: facts, charts, alerts and dashboards.
func packageQueries(m *Manifest) []string {
	var out []string
	for _, f := range m.Device.Views.Facts {
		out = append(out, f.Query)
	}
	for _, c := range m.Device.Views.Charts {
		for _, s := range c.Series {
			out = append(out, s.Query)
		}
	}
	for _, a := range m.Device.Alerts {
		out = append(out, a.Query)
	}
	for _, d := range m.Dashboards {
		for _, p := range d.Panels {
			out = append(out, p.Query)
			for _, s := range p.Series {
				out = append(out, s.Query)
			}
		}
	}
	return out
}

// "list.#" counts the elements of a list or the keys of an object.
func TestJSONCountPath(t *testing.T) {
	r := &Request{Format: "json", Metrics: []Metric{
		{Name: "list", Value: "a.#"},
		{Name: "object", Value: "b.#"},
		{Name: "empty", Value: "c.#"},
		{Name: "null", Value: "d.#"},
		{Name: "each", Each: "items", Value: "tags.#", Labels: map[string]string{"n": "n"}},
	}}
	samples, err := extract(r, []byte(`{"a":[1,2,3],"b":{"x":1,"y":2},"c":[],"d":null,"items":[{"n":"one","tags":["t"]},{"n":"two","tags":[]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, s := range samples {
		got[s.Name+s.Labels["n"]] = s.Value
	}
	want := map[string]float64{"list": 3, "object": 2, "empty": 0, "eachone": 1, "eachtwo": 0}
	if len(got) != len(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %v (found %v), want %v", k, g, ok, v)
		}
	}
	// "#" on a plain value is not a count
	if _, err := extract(&Request{Format: "json", Metrics: []Metric{{Name: "x", Value: "a.#"}}}, []byte(`{"a":"text"}`)); err == nil {
		t.Error("# on a string must fail")
	}
}
