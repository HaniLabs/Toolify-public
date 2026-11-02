import unittest
from unittest.mock import patch
from integrations.android import perfetto_capture as p

class PerfettoScope(unittest.TestCase):
 def test_configuration_cannot_escape_scope_or_budget(self):
  for package,seconds in [('com.app" }',10),('com.app',9),('com.app',121),('com.app',True)]:
   with self.assertRaises(ValueError):p.config(package,seconds)
  text=p.config('com.android.settings',10)
  self.assertIn('duration_ms: 10000',text)
  self.assertIn('atrace_apps: "com.android.settings"',text)
  self.assertNotIn('sched_switch',text)
 def test_analysis_scopes_all_app_queries_and_reports_omissions(self):
  queries=[]
  def query(trace,sql):
   queries.append(sql)
   if 'from process where' in sql:return [{'pid':'42','upid':'9','cmdline':'com.app'}]
   if 'count(*)' in sql:return [{'n':'2001'}]
   if 'from slice' in sql:return [{'pid':'42','tid':'43','upid':'9','ts':'9007199254740993','dur':'-1'} for _ in range(2001)]
   if 'from stats' in sql:return [{'name':'discarded','value':'3'}]
   return []
  with patch.object(p,'query',query):report=p.analyze('trace','com.app')
  self.assertEqual(report['omitted_app_slices'],1)
  self.assertEqual(report['slices'][0]['ts'],'9007199254740993')
  self.assertEqual(report['diagnostics'][0]['value'],3)
  for sql in queries[:3]:self.assertIn("cmdline='com.app'",sql)
  self.assertEqual(report['processes'][0]['pid'],42)
 def test_epoch_budget_fails_instead_of_silent_truncation(self):
  with patch.object(p,'query',return_value=[{}]*65):
   with self.assertRaises(RuntimeError):p.analyze('trace','com.app')
if __name__=='__main__':unittest.main()
