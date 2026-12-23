# Copyright (c) 2026, Jenifar and Contributors
# See license.txt
"""Regression tests for the security scan fixes on whitelisted methods."""

import frappe
from frappe.tests import IntegrationTestCase

# Whitelisted methods that change data. They must only accept POST so a link
# or image on another site cannot trigger them in a logged-in user's name.
WRITE_METHODS = [
	"gigworkers.gig_workers.doctype.gig_transaction.gig_transaction.register_gig_transaction",
	"gigworkers.gig_workers.doctype.gig_transaction.gig_transaction.resend_otp",
	"gigworkers.gig_workers.doctype.gig_transaction.gig_transaction.verify_otp",
	"gigworkers.gig_workers.doctype.gig_transaction.gig_transaction.confirm_transaction",
	"gigworkers.gig_workers.doctype.gig_transaction.gig_transaction.set_max_adjustment_attempts_setting",
	"gigworkers.gig_workers.doctype.service.service.update_rate",
	"gigworkers.gig_workers.page.aggregator_approval.aggregator_approval.set_auto_approve_days",
	"gigworkers.gig_workers.page.aggregator_approval.aggregator_approval.update_aggregator_status",
	"gigworkers.gig_workers.page.aggregator_approval.aggregator_approval.bulk_update_status",
	"gigworkers.gig_workers.page.bulk_gig_transaction_import.bulk_gig_transaction_import.start_import",
	"gigworkers.gig_workers.page.bulk_gig_worker_import.bulk_gig_worker_import.start_import",
]


class TestWhitelistSecurity(IntegrationTestCase):
	def test_write_methods_are_post_only(self):
		for path in WRITE_METHODS:
			with self.subTest(method=path):
				fn = frappe.get_attr(path)
				self.assertIn(fn, frappe.whitelisted)
				self.assertEqual(frappe.allowed_http_methods_for_whitelisted_func[fn], ["POST"])

