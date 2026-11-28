import os
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset

np.random.seed(42)
torch.manual_seed(42)


def generate_synthetic_traffic(num_samples: int = 20000):
    n_normal = int(num_samples * 0.8)
    n_anomaly = num_samples - n_normal

    normal_entropy = np.random.normal(loc=4.8, scale=1.1, size=n_normal).clip(0.5, 7.2)
    normal_window = np.random.choice([8192, 16384, 32768, 64240, 65535], size=n_normal) + np.random.randint(-500, 500, size=n_normal)
    normal_window = normal_window.clip(1024, 65535)
    normal_port = np.random.choice([22, 80, 443, 8080, 8443], size=n_normal)
    normal_len = np.random.normal(loc=600, scale=350, size=n_normal).clip(40, 1460)

    X_normal = np.column_stack([normal_entropy, normal_window, normal_port, normal_len])
    y_normal = np.zeros((n_normal, 1), dtype=np.float32)

    anomaly_entropy = np.random.uniform(7.4, 8.0, size=n_anomaly)
    anomaly_window = np.random.uniform(64, 1024, size=n_anomaly)
    anomaly_port = np.random.randint(1024, 65535, size=n_anomaly)
    anomaly_len = np.random.uniform(100, 1500, size=n_anomaly)

    X_anomaly = np.column_stack([anomaly_entropy, anomaly_window, anomaly_port, anomaly_len])
    y_anomaly = np.ones((n_anomaly, 1), dtype=np.float32)

    X = np.vstack([X_normal, X_anomaly]).astype(np.float32)
    y = np.vstack([y_normal, y_anomaly]).astype(np.float32)

    indices = np.random.permutation(num_samples)
    X, y = X[indices], y[indices]

    X[:, 0] = X[:, 0] / 8.0
    X[:, 1] = X[:, 1] / 65535.0
    X[:, 2] = X[:, 2] / 65535.0
    X[:, 3] = np.clip(X[:, 3] / 1500.0, 0.0, 1.0)

    return X, y


class TrafficAnomalyNet(nn.Module):
    def __init__(self):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(4, 16),
            nn.ReLU(),
            nn.Linear(16, 8),
            nn.ReLU(),
            nn.Linear(8, 1),
            nn.Sigmoid()
        )

    def forward(self, x):
        return self.net(x)


def train_and_export():
    print("Генерация синтетического датасета сетевого трафика...")
    X, y = generate_synthetic_traffic(20000)

    split = int(len(X) * 0.8)
    X_train, y_train = torch.tensor(X[:split]), torch.tensor(y[:split])
    X_test, y_test = torch.tensor(X[split:]), torch.tensor(y[split:])

    train_loader = DataLoader(TensorDataset(X_train, y_train), batch_size=128, shuffle=True)

    model = TrafficAnomalyNet()
    criterion = nn.BCELoss()
    optimizer = optim.Adam(model.parameters(), lr=0.005)

    print("Обучение нейросети...")
    for epoch in range(15):
        model.train()
        total_loss = 0.0
        for batch_x, batch_y in train_loader:
            optimizer.zero_grad()
            preds = model(batch_x)
            loss = criterion(preds, batch_y)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()

        if (epoch + 1) % 5 == 0:
            model.eval()
            with torch.no_grad():
                test_preds = (model(X_test) > 0.5).float()
                accuracy = (test_preds == y_test).float().mean().item()
            print(f"Эпоха {epoch + 1:02d}/15 | Loss: {total_loss / len(train_loader):.4f} | Test Accuracy: {accuracy * 100:.2f}%")

    os.makedirs("models", exist_ok=True)
    onnx_path = "models/anomaly_detector.onnx"

    model.eval()
    dummy_input = torch.randn(1, 4, dtype=torch.float32)

    torch.onnx.export(
        model,
        dummy_input,
        onnx_path,
        export_params=True,
        opset_version=17,
        do_constant_folding=True,
        input_names=["input"],
        output_names=["output"],
        dynamic_axes={
            "input": {0: "batch_size"},
            "output": {0: "batch_size"},
        },
    )
    print(f"Модель успешно экспортирована в {onnx_path}")


if __name__ == "__main__":
    train_and_export()
