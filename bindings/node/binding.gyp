{
  "targets": [
    {
      "target_name": "pax_node",
      "sources": ["src/pax_napi.c"],
      "include_dirs": ["../../include"],
      "libraries": ["-lpax"],
      "conditions": [
        ["OS=='linux'", {
          "cflags": ["-std=c11"]
        }]
      ]
    }
  ]
}
