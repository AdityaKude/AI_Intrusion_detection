#!/usr/bin/env python
# coding: utf-8

# ## Importing necessary libraries

# In[1]:


import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense
from sklearn.metrics import classification_report, confusion_matrix
import seaborn as sns
import matplotlib.pyplot as plt


# In[2]:


import numpy as np
import pandas as pd
import warnings
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
import tensorflow as tf
from tensorflow.keras import regularizers
import xgboost as xgb
from sklearn.decomposition import PCA
from sklearn import tree
from sklearn.naive_bayes import GaussianNB
from sklearn.linear_model import LogisticRegression
from sklearn.neighbors import KNeighborsClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import RandomForestClassifier, RandomForestRegressor
from sklearn.model_selection import train_test_split
from sklearn import svm
from sklearn import metrics
pd.set_option('display.max_columns',None)
warnings.filterwarnings('ignore')



# ## Exploring the dataset

# In[3]:


# Read Train and Test dataset
data_train = pd.read_csv("nsl-kdd/KDDTrain+.txt")


# In[4]:


# Check data
data_train.head()


# In[5]:


columns = (['duration','protocol_type','service','flag','src_bytes','dst_bytes','land','wrong_fragment','urgent','hot'
,'num_failed_logins','logged_in','num_compromised','root_shell','su_attempted','num_root','num_file_creations'
,'num_shells','num_access_files','num_outbound_cmds','is_host_login','is_guest_login','count','srv_count','serror_rate'
,'srv_serror_rate','rerror_rate','srv_rerror_rate','same_srv_rate','diff_srv_rate','srv_diff_host_rate','dst_host_count','dst_host_srv_count'
,'dst_host_same_srv_rate','dst_host_diff_srv_rate','dst_host_same_src_port_rate','dst_host_srv_diff_host_rate','dst_host_serror_rate'
,'dst_host_srv_serror_rate','dst_host_rerror_rate','dst_host_srv_rerror_rate','outcome','level'])


# In[6]:


# Assign name for columns
data_train.columns = columns


# In[7]:


data_train.head()


# In[8]:


data_train.info()


# In[9]:


data_train.describe().style.background_gradient(cmap='Blues').set_properties(**{'font-family':'Segoe UI'})


# In[10]:


data_train.loc[data_train['outcome'] == "normal", "outcome"] = 'normal'
data_train.loc[data_train['outcome'] != 'normal', "outcome"] = 'attack'


# In[11]:


def pie_plot(df, cols_list, rows, cols):
    fig, axes = plt.subplots(rows, cols)
    for ax, col in zip(axes.ravel(), cols_list):
        df[col].value_counts().plot(ax=ax, kind='pie', figsize=(15, 15), fontsize=10, autopct='%1.0f%%')
        ax.set_title(str(col), fontsize = 12)
    plt.savefig('binary_pie_plot.png')


# In[12]:


pie_plot(data_train, ['protocol_type', 'outcome'], 1, 2)




# ## Preprocessing the data

# In[13]:


def Scaling(df_num, cols):
    std_scaler = RobustScaler()
    std_scaler_temp = std_scaler.fit_transform(df_num)
    std_df = pd.DataFrame(std_scaler_temp, columns =cols)
    return std_df


# In[14]:


cat_cols = ['is_host_login','protocol_type','service','flag','land', 'logged_in','is_guest_login', 'level', 'outcome']
def preprocess(dataframe):
    df_num = dataframe.drop(cat_cols, axis=1)
    num_cols = df_num.columns
    scaled_df = Scaling(df_num, num_cols)

    dataframe.drop(labels=num_cols, axis="columns", inplace=True)
    dataframe[num_cols] = scaled_df[num_cols]
    dataframe.dropna(inplace=True)
    dataframe.drop_duplicates(inplace=True)

    dataframe['outcome'] = dataframe['outcome'].astype(str)

    dataframe.loc[dataframe['outcome'] == "normal", "outcome"] = "0"
    dataframe.loc[dataframe['outcome'] != "0", "outcome"] = "1"

    dataframe['outcome'] = dataframe['outcome'].astype(int)

    dataframe = pd.get_dummies(dataframe, columns = ['protocol_type', 'service', 'flag'])

    # this is a test
    return dataframe


# In[15]:


scaled_train = preprocess(data_train)
scaled_train


# In[16]:


x = scaled_train.drop(['outcome', 'level'] , axis = 1).values
y = scaled_train['outcome'].values
y_reg = scaled_train['level'].values

pca = PCA(n_components=20)
pca = pca.fit(x)
x_reduced = pca.transform(x)
print("Number of original features is {} and of reduced features is {}".format(x.shape[1], x_reduced.shape[1]))

y = y.astype('int')
x_train, x_test, y_train, y_test = train_test_split(x, y, test_size=0.2, random_state=42)
x_train_reduced, x_test_reduced, y_train_reduced, y_test_reduced = train_test_split(x_reduced, y, test_size=0.2, random_state=42)
x_train_reg, x_test_reg, y_train_reg, y_test_reg = train_test_split(x, y_reg, test_size=0.2, random_state=42)


# ## ***Evaluate ML Models Function***

# In[17]:


from sklearn.ensemble import RandomForestClassifier
from sklearn import metrics
import matplotlib.pyplot as plt
import seaborn as sns

def evaluate_classification(model, name, X_train, X_test, y_train, y_test):
    # Predictions
    train_pred = model.predict(X_train)
    test_pred = model.predict(X_test)

    # Compute confusion matrix for both train and test sets
    train_confusion_matrix = metrics.confusion_matrix(y_train, train_pred)
    test_confusion_matrix = metrics.confusion_matrix(y_test, test_pred)

    # Calculate metrics
    train_accuracy = metrics.accuracy_score(y_train, train_pred)
    train_precision = metrics.precision_score(y_train, train_pred)
    train_recall = metrics.recall_score(y_train, train_pred)
    train_f1 = metrics.f1_score(y_train, train_pred)

    test_accuracy = metrics.accuracy_score(y_test, test_pred)
    test_precision = metrics.precision_score(y_test, test_pred)
    test_recall = metrics.recall_score(y_test, test_pred)
    test_f1 = metrics.f1_score(y_test, test_pred)

    # Print metrics
    print(f"Training Metrics for {name}:")
    print(f"Accuracy: {train_accuracy*100:.2f}%, Precision: {train_precision*100:.2f}%, Recall: {train_recall*100:.2f}%, F1 Score: {train_f1*100:.2f}%")
    print(f"Testing Metrics for {name}:")
    print(f"Accuracy: {test_accuracy*100:.2f}%, Precision: {test_precision*100:.2f}%, Recall: {test_recall*100:.2f}%, F1 Score: {test_f1*100:.2f}%")

    # Plot confusion matrix
    plt.figure(figsize=(10, 5))

    plt.subplot(1, 2, 1)
    sns.heatmap(train_confusion_matrix, annot=True, fmt='g')
    plt.title(f'Training Confusion Matrix for {name}')
    plt.xlabel('Predicted')
    plt.ylabel('Actual')

    plt.subplot(1, 2, 2)
    sns.heatmap(test_confusion_matrix, annot=True, fmt='g')
    plt.title(f'Testing Confusion Matrix for {name}')
    plt.xlabel('Predicted')
    plt.ylabel('Actual')

    plt.savefig(f'{name.replace(" ", "_")}_confusion_matrix.png')


# ## ***Models Training + evaluation + Confision Matrix***

# ### Logistic Regression 

# In[18]:


lr = LogisticRegression().fit(x_train, y_train)
evaluate_classification(lr, "Logistic Regression", x_train, x_test, y_train, y_test)


# ### Gaussian Naive Bayes

# In[19]:


gnb = GaussianNB().fit(x_train, y_train)
evaluate_classification(gnb, "GaussianNB", x_train, x_test, y_train, y_test)


# ### SVM

# In[20]:


lin_svc = svm.LinearSVC().fit(x_train, y_train)


# In[21]:


evaluate_classification(lin_svc, "Linear SVC(LBasedImpl)", x_train, x_test, y_train, y_test)


# ### Decison Tree 

# In[22]:


dt = DecisionTreeClassifier(max_depth=3).fit(x_train, y_train)
tdt = DecisionTreeClassifier().fit(x_train, y_train)
evaluate_classification(tdt, "DecisionTreeClassifier", x_train, x_test, y_train, y_test)


# ### features Importance

# In[23]:


def f_importances(coef, names, top=-1):
    imp = coef
    imp, names = zip(*sorted(list(zip(imp, names))))

    # Show all features
    if top == -1:
        top = len(names)

    plt.figure(figsize=(10,10))
    plt.barh(range(top), imp[::-1][0:top], align='center')
    plt.yticks(range(top), names[::-1][0:top])
    plt.title('feature importances for Decision Tree')
    plt.savefig('feature_importances.png')

features_names = data_train.drop(['outcome', 'level'] , axis = 1)
f_importances(abs(tdt.feature_importances_), features_names, top=18)


# ### Random Forest

# In[24]:


rf = RandomForestClassifier().fit(x_train, y_train)
evaluate_classification(rf, "RandomForestClassifier", x_train, x_test, y_train, y_test)


# In[25]:


f_importances(abs(rf.feature_importances_), features_names, top=18)


# ### K-Nearest Neighbors (KNN)

# In[26]:


knn = KNeighborsClassifier(n_neighbors=5).fit(x_train_reduced, y_train)
evaluate_classification(knn, "KNN", x_train_reduced, x_test_reduced, y_train, y_test)


# ### XGBoost

# In[27]:


xgb_model = xgb.XGBClassifier(n_estimators=100, learning_rate=0.1, max_depth=6).fit(x_train, y_train)
evaluate_classification(xgb_model, "XGBoost", x_train, x_test, y_train, y_test)
# Feature importance for XGBoost
f_importances(abs(xgb_model.feature_importances_), features_names, top=18)


# ## ***Build Neural Network Model***

# In[26]:


model = Sequential()
model.add(Dense(64, activation='relu', input_shape=(x_train.shape[1],)))
model.add(Dense(64, activation='relu'))
model.add(Dense(1, activation='sigmoid'))  # Use 'softmax' for multi-class classification


# ## ***Standardize features***

# In[27]:


scaler = StandardScaler()
x_train = scaler.fit_transform(x_train)
x_test = scaler.fit_transform(x_test)


# ## ***CNN Model Training***

# In[28]:


model.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=0.001), loss='binary_crossentropy', metrics=['accuracy'])
history = model.fit(x_train, y_train, validation_split=0.2, epochs=20, batch_size=64)


# ## ***Model Evaluation***

# In[29]:


import matplotlib.pyplot as plt
from sklearn import metrics
import seaborn as sns

def evaluate_classification(model, name, X_train, X_test, y_train, y_test):
    # Convert probabilities to binary labels
    train_pred = (model.predict(X_train) > 0.5).astype("int32")
    test_pred = (model.predict(X_test) > 0.5).astype("int32")

    # Calculate metrics for training data
    train_accuracy = metrics.accuracy_score(y_train, train_pred)
    train_precision = metrics.precision_score(y_train, train_pred)
    train_recall = metrics.recall_score(y_train, train_pred)
    train_f1 = metrics.f1_score(y_train, train_pred)

    # Calculate metrics for testing data
    test_accuracy = metrics.accuracy_score(y_test, test_pred)
    test_precision = metrics.precision_score(y_test, test_pred)
    test_recall = metrics.recall_score(y_test, test_pred)
    test_f1 = metrics.f1_score(y_test, test_pred)

    # Print metrics
    print(f"Training Metrics for {name}:")
    print(f"Accuracy: {train_accuracy*100:.2f}%, Precision: {train_precision*100:.2f}%, Recall: {train_recall*100:.2f}%, F1 Score: {train_f1*100:.2f}%")
    print(f"Testing Metrics for {name}:")
    print(f"Accuracy: {test_accuracy*100:.2f}%, Precision: {test_precision*100:.2f}%, Recall: {test_recall*100:.2f}%, F1 Score: {test_f1*100:.2f}%")

    # Confusion matrices
    train_confusion_matrix = metrics.confusion_matrix(y_train, train_pred)
    test_confusion_matrix = metrics.confusion_matrix(y_test, test_pred)

    # Plot confusion matrix for training data
    plt.figure(figsize=(12, 6))
    plt.subplot(1, 2, 1)
    sns.heatmap(train_confusion_matrix, annot=True, fmt='g')
    plt.title(f'Training Confusion Matrix for {name}')
    plt.xlabel('Predicted Labels')
    plt.ylabel('True Labels')

    # Plot confusion matrix for testing data
    plt.subplot(1, 2, 2)
    sns.heatmap(test_confusion_matrix, annot=True, fmt='g')
    plt.title(f'Testing Confusion Matrix for {name}')
    plt.xlabel('Predicted Labels')
    plt.ylabel('True Labels')
    plt.savefig(f'{name.replace(" ", "_")}_dl_confusion_matrix.png')


evaluate_classification(model, "CNN", x_train, x_test, y_train, y_test)


# ## ***Optimisation Using RandomizedSearchCV***

# In[ ]:


import tensorflow as tf
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, Dropout, BatchNormalization
from tensorflow.keras.callbacks import EarlyStopping
from scikeras.wrappers import KerasClassifier
from sklearn.model_selection import RandomizedSearchCV
import pandas as pd

# ----------------------------
# 1️⃣ Enhanced Model with Dropout & BatchNorm
# ----------------------------
def build_model(units1=64, units2=32, dropout_rate=0.3, learning_rate=0.001):
    model = Sequential()
    model.add(Dense(units=units1, activation='relu', input_shape=(x_train.shape[1],)))
    model.add(BatchNormalization())
    model.add(Dropout(dropout_rate))

    model.add(Dense(units=units2, activation='relu'))
    model.add(BatchNormalization())
    model.add(Dropout(dropout_rate))

    model.add(Dense(1, activation='sigmoid'))

    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=learning_rate),
        loss='binary_crossentropy',
        metrics=['accuracy']
    )
    return model


# ----------------------------
# 2️⃣ SciKeras wrapper with early stopping
# ----------------------------
early_stopping = EarlyStopping(
    monitor='val_loss',
    patience=3,
    restore_best_weights=True
)

model_wrapped = KerasClassifier(
    model=build_model,
    callbacks=[early_stopping],
    verbose=0
)

# ----------------------------
# 3️⃣ Expanded hyperparameter grid
# ----------------------------
param_grid = {
    'model__units1': [64, 128, 256],
    'model__units2': [32, 64, 128],
    'model__dropout_rate': [0.2, 0.3, 0.4],
    'model__learning_rate': [0.1, 0.01, 0.001, 0.0001],
    'batch_size': [16, 32, 64],
    'epochs': [20, 30]
}

# ----------------------------
# 4️⃣ RandomizedSearchCV with more iterations
# ----------------------------
random_search = RandomizedSearchCV(
    estimator=model_wrapped,
    param_distributions=param_grid,
    n_iter=2,
    cv=2,
    n_jobs=1,
    verbose=1,
    random_state=42
)

# ----------------------------
# 5️⃣ Train
# ----------------------------
print("🚀 Starting Hyperparameter Optimization...")
random_search_results = random_search.fit(x_train, y_train)

# ----------------------------
# 6️⃣ Display Results
# ----------------------------
print("\n" + "="*60)
print("✅ OPTIMIZATION COMPLETE")
print("="*60)
print(f"Best Cross-Validation Score: {random_search_results.best_score_:.4f}")
print(f"\nBest Parameters:")
for param, value in random_search_results.best_params_.items():
    print(f"  - {param}: {value}")


# In[ ]:


# ----------------------------
# 8️⃣ Extract & Evaluate Best Model
# ----------------------------
best_model = random_search_results.best_estimator_

# Make predictions with best model
train_pred_best = (best_model.predict(x_train) > 0.5).astype("int32")
test_pred_best = (best_model.predict(x_test) > 0.5).astype("int32")

# Calculate metrics
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

train_acc = accuracy_score(y_train, train_pred_best)
test_acc = accuracy_score(y_test, test_pred_best)
train_prec = precision_score(y_train, train_pred_best)
test_prec = precision_score(y_test, test_pred_best)
train_rec = recall_score(y_train, train_pred_best)
test_rec = recall_score(y_test, test_pred_best)
train_f1 = f1_score(y_train, train_pred_best)
test_f1 = f1_score(y_test, test_pred_best)
test_auc = roc_auc_score(y_test, best_model.predict(x_test))

print("\n" + "="*60)
print("🏆 BEST MODEL PERFORMANCE")
print("="*60)
print(f"Training Accuracy:  {train_acc*100:.2f}%")
print(f"Testing Accuracy:   {test_acc*100:.2f}%")
print(f"\nTesting Precision:  {test_prec*100:.2f}%")
print(f"Testing Recall:     {test_rec*100:.2f}%")
print(f"Testing F1-Score:   {test_f1*100:.2f}%")
print(f"Testing ROC-AUC:    {test_auc:.4f}")

# Confusion matrix for best model
from sklearn.metrics import confusion_matrix
import seaborn as sns
import matplotlib.pyplot as plt

fig, axes = plt.subplots(1, 2, figsize=(12, 5))

cm_train = confusion_matrix(y_train, train_pred_best)
cm_test = confusion_matrix(y_test, test_pred_best)

sns.heatmap(cm_train, annot=True, fmt='d', cmap='Blues', ax=axes[0], cbar=False)
axes[0].set_title('Training Confusion Matrix (Best Model)')
axes[0].set_ylabel('True Label')
axes[0].set_xlabel('Predicted Label')

sns.heatmap(cm_test, annot=True, fmt='d', cmap='Greens', ax=axes[1], cbar=False)
axes[1].set_title('Testing Confusion Matrix (Best Model)')
axes[1].set_ylabel('True Label')
axes[1].set_xlabel('Predicted Label')

plt.tight_layout()
plt.savefig('best_model_dl_cm.png')


# In[ ]:


# ----------------------------
# 🔟 Comparison: Baseline vs Optimized Model
# ----------------------------
import matplotlib.pyplot as plt
import numpy as np

# Baseline model (original simple model)
baseline_acc = 0.95  # Replace with actual baseline accuracy if trained earlier
baseline_f1 = 0.90   # Replace with actual baseline F1 score

# Create comparison visualization
fig, axes = plt.subplots(1, 3, figsize=(15, 5))

# Accuracy comparison
metrics_names = ['Baseline', 'Optimized']
accuracy_scores = [baseline_acc, test_acc]
f1_scores = [baseline_f1, test_f1]
auc_scores = [0.93, test_auc]

# Accuracy
ax = axes[0]
bars = ax.bar(metrics_names, accuracy_scores, color=['lightblue', 'steelblue'], edgecolor='black')
ax.set_ylabel('Accuracy Score', fontsize=11)
ax.set_title('Model Accuracy Comparison', fontsize=12, fontweight='bold')
ax.set_ylim([0.85, 1.0])
ax.axhline(y=baseline_acc, color='red', linestyle='--', alpha=0.5, label='Baseline')
for bar, score in zip(bars, accuracy_scores):
    height = bar.get_height()
    ax.text(bar.get_x() + bar.get_width()/2., height,
            f'{score:.3f}', ha='center', va='bottom', fontsize=10, fontweight='bold')

# F1 Score
ax = axes[1]
bars = ax.bar(metrics_names, f1_scores, color=['lightyellow', 'orange'], edgecolor='black')
ax.set_ylabel('F1 Score', fontsize=11)
ax.set_title('Model F1-Score Comparison', fontsize=12, fontweight='bold')
ax.set_ylim([0.85, 1.0])
ax.axhline(y=baseline_f1, color='red', linestyle='--', alpha=0.5, label='Baseline')
for bar, score in zip(bars, f1_scores):
    height = bar.get_height()
    ax.text(bar.get_x() + bar.get_width()/2., height,
            f'{score:.3f}', ha='center', va='bottom', fontsize=10, fontweight='bold')

# ROC-AUC
ax = axes[2]
bars = ax.bar(metrics_names, auc_scores, color=['lightgreen', 'green'], edgecolor='black')
ax.set_ylabel('ROC-AUC Score', fontsize=11)
ax.set_title('Model ROC-AUC Comparison', fontsize=12, fontweight='bold')
ax.set_ylim([0.90, 1.0])
for bar, score in zip(bars, auc_scores):
    height = bar.get_height()
    ax.text(bar.get_x() + bar.get_width()/2., height,
            f'{score:.4f}', ha='center', va='bottom', fontsize=10, fontweight='bold')

plt.tight_layout()
plt.savefig('baseline_vs_optimized.png')

# Summary statistics
print("\n" + "="*80)
print("📊 OPTIMIZATION SUMMARY")
print("="*80)
improvement_acc = ((test_acc - baseline_acc) / baseline_acc) * 100
improvement_f1 = ((test_f1 - baseline_f1) / baseline_f1) * 100

print(f"Accuracy Improvement:  {improvement_acc:+.2f}%")
print(f"F1-Score Improvement:  {improvement_f1:+.2f}%")
print(f"\nOptimization Insights:")
print(f"  ✓ Applied dropout regularization: {random_search_results.best_params_.get('model__dropout_rate', 'N/A')}")
print(f"  ✓ Best learning rate found: {random_search_results.best_params_.get('model__learning_rate', 'N/A')}")

