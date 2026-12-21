"""Bind the App's proxy → Site Structure logic onto a SimpleNamespace stub, so
a test drives `_proxy_node` / `_proxy_graph_add` without building the full Tk
app:

    from _proxy_stub import bind_proxy_graph
    app = types.SimpleNamespace(graph_panel=gp, ...)
    bind_proxy_graph(app)

Every `_proxy*` / `_PROXY*` member of App is copied with its real binding
(method → bound to the stub, staticmethod → plain function, classmethod → bound
to App, constant → value). New helpers the graph builder grows are picked up
automatically instead of breaking every stub with AttributeError.
"""
import inspect

from _bootstrap import mitmagick as R


def bind_proxy_graph(app):
    for name, raw in vars(R.app).items():
        if not name.lower().startswith('_proxy'):
            continue
        if isinstance(raw, staticmethod):
            val = raw.__func__
        elif isinstance(raw, classmethod):
            val = getattr(R.app, name)
        elif inspect.isfunction(raw):
            val = raw.__get__(app)
        else:
            val = raw
        setattr(app, name, val)
    return app
