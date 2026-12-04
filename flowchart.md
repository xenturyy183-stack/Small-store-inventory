# Small Store Inventory Flowchart

```mermaid
flowchart TD
    A([Start]) --> B[Add or update an item]
    B --> C[Save current stock quantity]
    C --> D{At or below reorder level?}
    D -->|Yes| E[Reorder item]
    E --> F[Update quantity when stock arrives]
    F --> C
    D -->|No| G[Continue tracking stock]
    G --> B
```
