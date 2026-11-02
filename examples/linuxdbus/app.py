#!/usr/bin/env python3
"""Controlled native fixture: GUI lookup calls a real read-only D-Bus method."""
import gi,json

gi.require_version('Gtk','3.0')
from gi.repository import Gio,GLib,Gtk

BUS='org.workflow.EvidenceFixture'
PATH='/org/workflow/EvidenceFixture'
XML='''<node><interface name="org.workflow.EvidenceFixture"><method name="Lookup"><arg name="query" type="s" direction="in"/><arg name="result" type="s" direction="out"/></method></interface></node>'''
DATA=[{'name':'blue notebook','stock':7},{'name':'red notebook','stock':3},{'name':'blue pen','stock':12}]
bus=Gio.bus_get_sync(Gio.BusType.SESSION,None)
reply=bus.call_sync('org.freedesktop.DBus','/org/freedesktop/DBus','org.freedesktop.DBus','RequestName',GLib.Variant('(su)',(BUS,4)),GLib.VariantType.new('(u)'),Gio.DBusCallFlags.NONE,3000,None)
if reply.unpack()[0]!=1:raise RuntimeError('fixture bus name already owned')

def lookup(connection,sender,path,interface,method,parameters,invocation):
 if method!='Lookup':invocation.return_dbus_error(BUS+'.UnknownMethod','Unknown operation');return
 query=parameters.unpack()[0]
 if len(query)>200:invocation.return_dbus_error(BUS+'.InvalidInput','Query too long');return
 items=[x for x in DATA if query.casefold() in x['name'].casefold()]
 result={'query':query,'items':items,'total_stock':sum(x['stock'] for x in items)}
 invocation.return_value(GLib.Variant('(s)',(json.dumps(result,separators=(',',':')),)))

registration=bus.register_object(PATH,Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0],lookup,None,None)
window=Gtk.Window(title='Workflow D-Bus Catalog');window.set_default_size(620,220);window.connect('destroy',Gtk.main_quit)
box=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=12);box.set_border_width(20);window.add(box)
query=Gtk.Entry();query.get_accessible().set_name('Search products');box.pack_start(query,False,False,0)
button=Gtk.Button(label='Lookup');box.pack_start(button,False,False,0)
result=Gtk.Entry();result.set_editable(False);result.get_accessible().set_name('Result');box.pack_start(result,False,False,0)

def finished(connection,task):
 try:result.set_text(connection.call_finish(task).unpack()[0])
 except GLib.Error:result.set_text('Lookup failed')
 button.set_sensitive(True)
def clicked(_):
 button.set_sensitive(False)
 bus.call(BUS,PATH,BUS,'Lookup',GLib.Variant('(s)',(query.get_text(),)),GLib.VariantType.new('(s)'),Gio.DBusCallFlags.NONE,3000,None,finished)
button.connect('clicked',clicked)
window.show_all();Gtk.main()
bus.unregister_object(registration)
