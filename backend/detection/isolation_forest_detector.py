from sklearn.ensemble import IsolationForest


def train_detector(df):

    model = IsolationForest(
        contamination=0.05,
        random_state=42
    )

    model.fit(df)

    predictions = model.predict(df)

    return predictions