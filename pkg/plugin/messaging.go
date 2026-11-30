// Copyright 2022 Paul Greenberg greenpau@outlook.com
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

package plugin

import (
	"context"
	"time"

	"github.com/greenpau/go-authcrunch/pkg/messaging"
)

// MessagingProviderBackendModule validates configuration without opening storage.
// Each factory call transfers a fresh provider and optional io.Closer to the app.
// On failure, return a closable partial result or unwind before returning nil.
// Module Cleanup must not close returned providers. The constructor context only
// bounds setup; the app owns worker cancellation separately from Caddy cleanup.
type MessagingProviderBackendModule interface {
	MessagingProviderName() (string, error)
	NewMessagingProvider(context.Context) (messaging.Provider, error)
}

// MessagingDeliveryFactory opts a backend into the host's managed delivery
// worker. The queue borrows the runtime returned by NewMessagingProvider and
// may not close it. An empty provider name disables delivery.
type MessagingDeliveryFactory interface {
	DeliveryProviderName() string
	NewMessagingDelivery(messaging.Provider) (MessagingDeliveryQueue, error)
}

// MessagingDeliveryQueue leases one message at a time. A nil message and
// nil error indicate no available delivery.
type MessagingDeliveryQueue interface {
	ClaimDelivery(context.Context) (*MessagingDelivery, error)
}

// MessagingDelivery carries one claimed message and its acknowledgement.
// The worker uses the lease deadline to reserve time for acknowledgement.
type MessagingDelivery struct {
	Subject, Body string
	Recipients    []string
	LeaseExpires  time.Time
	Acknowledge   func(context.Context) error
}
