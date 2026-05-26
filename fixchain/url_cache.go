// Copyright 2016 Google LLC. All Rights Reserved.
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

package fixchain

import (
	"net/http"
	"sync"
)

type lockedCache struct {
	m map[string][]byte
	sync.RWMutex
}

func (c *lockedCache) get(str string) ([]byte, bool) { _ = "STUB: not implemented"; return nil, false }

func (c *lockedCache) set(str string, b []byte) { _ = "STUB: not implemented"; return }

func newLockedCache() *lockedCache { _ = "STUB: not implemented"; return nil }

type urlCache struct {
	client *http.Client
	cache  *lockedCache

	hit       uint32
	miss      uint32
	errors    uint32
	badStatus uint32
	readFail  uint32
}

func (u *urlCache) getURL(url string) ([]byte, error) { _ = "STUB: not implemented"; return nil, nil }

// TODO(katjoyce): Add caching of permanent errors.

func newURLCache(c *http.Client, logStats bool) *urlCache { _ = "STUB: not implemented"; return nil }
