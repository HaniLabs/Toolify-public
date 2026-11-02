package spaces

import "testing"

func TestDBusMethodRejectsUnboundedOrAmbiguousAuthority(t *testing.T) {
	valid := DBusMethod{BusName: "org.example.Catalog", ObjectPath: "/org/example/Catalog", Interface: "org.example.Catalog", Member: "Lookup", ReadOnlyAssurance: "Owner confirms this method only reads catalog data.", MaxInputBytes: 200, MaxOutputBytes: 65536, MaxCalls: 3}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*DBusMethod){
		func(m *DBusMethod) { m.BusName = ":1.42" }, func(m *DBusMethod) { m.BusName = "org.freedesktop.DBus" }, func(m *DBusMethod) { m.ObjectPath = "/x/../y" }, func(m *DBusMethod) { m.Member = "Method; shell" }, func(m *DBusMethod) { m.Interface = "not-an-interface" }, func(m *DBusMethod) { m.ReadOnlyAssurance = "" }, func(m *DBusMethod) { m.MaxCalls = 33 }, func(m *DBusMethod) { m.MaxOutputBytes = 65537 }, func(m *DBusMethod) { m.MaxInputBytes = 4097 },
	} {
		bad := valid
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("invalid authority admitted", bad)
		}
	}
}
