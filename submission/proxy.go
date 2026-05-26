// Copyright 2019 Google LLC. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package submission contains code and structs for certificates submission proxy.
package submission

import (
	"context"
	"sync"
	"time"

	"github.com/google/certificate-transparency-go/loglist3"
	"github.com/google/trillian/monitoring"
)

// CTPolicyType indicates CT-policy used for certificate submission.
type CTPolicyType int

// Policy type values:
const (
	ChromeCTPolicy CTPolicyType = iota
	AppleCTPolicy
)

var (
	proxyOnce      sync.Once
	logListUpdates monitoring.Counter
	rspLatency     monitoring.Histogram // ep => value
)

// proxyInitMetrics initializes all the exported metrics.
func proxyInitMetrics(mf monitoring.MetricFactory) { _ = "STUB: not implemented"; return }

// DistributorBuilder builds distributor instance for a given Log list.
type DistributorBuilder func(*loglist3.LogList) (*Distributor, error)

// GetDistributorBuilder given CT-policy type and Log-client builder produces
// Distributor c-tor.
func GetDistributorBuilder(plc CTPolicyType, lcBuilder LogClientBuilder, mf monitoring.MetricFactory) DistributorBuilder {
	_ = "STUB: not implemented"
	return *new(DistributorBuilder)
}

// ASN1MarshalSCTs serializes list of AssignedSCTs according to RFC6962 3.3
func ASN1MarshalSCTs(scts []*AssignedSCT) ([]byte, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// Proxy wraps Log List updates watcher and Distributor running on fresh Log List.
type Proxy struct {
	Init chan bool

	llRefreshInterval    time.Duration
	rootsRefreshInterval time.Duration

	llWatcher          *LogListManager
	distributorBuilder DistributorBuilder

	distMu     sync.RWMutex // guards the distributor
	dist       *Distributor
	distCancel context.CancelFunc // used to cancel distributor updates
}

// NewProxy creates an inactive Proxy instance. Call Run() to activate.
func NewProxy(llm *LogListManager, db DistributorBuilder, mf monitoring.MetricFactory) *Proxy {
	_ = "STUB: not implemented"
	return nil
}

// Run starts regular LogList checks and associated Distributor initialization.
// Sends true via Init channel when init is complete.
// Terminates upon context cancellation.
func (p *Proxy) Run(ctx context.Context, llRefresh time.Duration, rootsRefresh time.Duration) {
	_ = "STUB: not implemented"
	return
}

// restartDistributor activates new Distributor instance with Log List provided
// and sets it as active.
func (p *Proxy) restartDistributor(ctx context.Context, ll *loglist3.LogList) error {
	_ = "STUB: not implemented"
	return nil
}

// losing ll info. No good.

// Start refreshing roots periodically so they stay up-to-date.

// AddPreChain passes call to underlying Distributor instance.
func (p *Proxy) AddPreChain(ctx context.Context, rawChain [][]byte, loadPendingLogs bool) ([]*AssignedSCT, error) {
	_ = "STUB: not implemented"
	return nil, nil
}

// AddChain passes call to underlying Distributor instance.
func (p *Proxy) AddChain(ctx context.Context, rawChain [][]byte, loadPendingLogs bool) ([]*AssignedSCT, error) {
	_ = "STUB: not implemented"
	return nil, nil
}
