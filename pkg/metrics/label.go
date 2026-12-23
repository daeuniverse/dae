/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import "strings"

// labelValue makes a name from the configuration or a subscription safe to
// export: an invalid UTF-8 label value panics the scrape and stops the process.
func labelValue(value string) string {
	return strings.ToValidUTF8(value, "\uFFFD")
}
